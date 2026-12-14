(ns qrsl.ssrf.client
  "SSRF-safe HTTP client built on Apache HttpClient 5.

  Security model
  --------------
  * Zero-TOCTOU DNS pinning: a custom `DnsResolver` is attached to
    `PoolingHttpClientConnectionManagerBuilder` (via `setDnsResolver`) and the
    manager is wired into `HttpClientBuilder` with `setConnectionManager`.
    `HttpClientBuilder` has no `setDnsResolver` in HttpClient 5 and is never
    used for that.
  * Defense in depth: every hop is pre-validated (IP literal or DNS answers),
    and after connecting the actual peer address is read from the client
    context (`HttpClientContext → EndpointDetails → getRemoteAddress`) and
    checked against the same blocklist.
  * Redirects are never handled by HttpClient (`disableRedirectHandling`);
    an explicit loop enforces scheme, hop limit, wall-clock budget, response
    size cap, loop detection and cross-origin header stripping.

  The public entry points return structured maps and never throw for network,
  DNS, validation or timeout failures."
  (:require [clojure.string :as str]
            [qrsl.ssrf.ip :as ip]
            [qrsl.ssrf.url :as url])
  (:import (java.io ByteArrayOutputStream IOException)
           (java.net InetAddress InetSocketAddress SocketTimeoutException
                     UnknownHostException URI)
           (java.nio.charset StandardCharsets)
           (java.util.concurrent Callable ExecutionException ExecutorService
                                 Executors Future TimeUnit TimeoutException)
           (org.apache.hc.client5.http DnsResolver)
           (org.apache.hc.client5.http.classic.methods HttpUriRequestBase)
           (org.apache.hc.client5.http.config ConnectionConfig RequestConfig)
           (org.apache.hc.client5.http.impl.classic CloseableHttpClient
                                                    HttpClientBuilder)
           (org.apache.hc.client5.http.impl.io PoolingHttpClientConnectionManagerBuilder)
           (org.apache.hc.client5.http.protocol HttpClientContext)
           (org.apache.hc.core5.http ClassicHttpRequest ClassicHttpResponse
                                    ConnectionReuseStrategy EndpointDetails
                                    HttpEntity Header HttpMessage)
           (org.apache.hc.core5.http.io HttpClientResponseHandler SocketConfig)
           (org.apache.hc.core5.http.protocol HttpContext)
           (org.apache.hc.core5.util Timeout)))

;; ---------------------------------------------------------------------------
;; Defaults
;; ---------------------------------------------------------------------------

(def defaults
  {:max-redirects 5
   :budget-ms 5000
   :hop-timeout-ms 2000
   :max-response-bytes 65536
   :max-location-length url/max-location-length
   :max-connections 16
   :user-agent "qrsl-ssrf/0.1"
   :allow-loopback? false
   :allow-public-transition? false
   :follow-redirects? true
   :headers {}})

(def ^:private redirect-statuses #{301 302 303 307 308})

(def ^:private forbidden-request-headers
  "Headers the caller may not override: framing, routing and compression
  negotiation are owned by the client."
  #{"host" "content-length" "connection" "transfer-encoding" "upgrade"
    "proxy-connection" "te" "trailer" "accept-encoding"})

;; ---------------------------------------------------------------------------
;; Address helpers
;; ---------------------------------------------------------------------------

(defn- literal-inet-address
  "Build an InetAddress from an IP literal only (never performs DNS).
  Returns nil for hostnames or malformed literals."
  ^InetAddress [s]
  (when-let [b (ip/address-bytes s)]
    (InetAddress/getByAddress ^String s ^bytes b)))

(defn- address-blocked?
  "True when `addr` is blocked under `opts`. `:allow-addresses` is a test-only
  set of InetAddress values that bypass the blocklist for a specific literal."
  [^InetAddress addr opts]
  (let [b (.getAddress addr)
        allow (:allow-addresses opts)]
    (if (and allow (some (fn [^InetAddress a]
                           (= (seq (.getAddress a)) (seq b)))
                         allow))
      false
      (ip/blocked-address-bytes? b opts))))

(defn- resolve-host
  "Resolve `host` using the injected resolver (or `InetAddress/getAllByName`).
  Returns {:ok? true :addresses [...]} or {:ok? false :message ...}."
  [resolver host]
  (try
    (let [raw (cond
                (fn? resolver) (resolver host)
                (instance? java.util.function.Function resolver) (.apply ^java.util.function.Function resolver host)
                :else (seq (InetAddress/getAllByName ^String host)))
          raw (cond
                (instance? InetAddress raw) [raw]
                (string? raw) [raw]
                :else raw)
          addrs (mapv (fn [x]
                        (cond
                          (instance? InetAddress x) x
                          (string? x) (literal-inet-address x)
                          :else nil))
                      raw)]
      (if (or (empty? addrs) (some nil? addrs))
        {:ok? false :message (str "unusable DNS answer for " host)}
        {:ok? true :addresses addrs}))
    (catch Throwable t
      {:ok? false :message (or (.getMessage t) (.getName (class t)))})))

(defn- check-literal-host
  "Pure pre-connection check for IP-literal hosts.

  Non-global IP literals are rejected here, before any DNS lookup or
  HttpClient call. Hostnames pass through untouched: they are resolved and
  validated exactly once, inside the pinning DnsResolver at connect time."
  [opts host ip-info]
  (if ip-info
    (let [addr (literal-inet-address host)]
      (cond
        (nil? addr) {:ok? false :error {:code :ssrf/invalid-host
                                        :message (str "unparseable IP literal " host)}}
        (address-blocked? addr opts)
        {:ok? false :error {:code :ssrf/blocked-ip
                            :message (str "blocked non-public destination " host)
                            :address (.getHostAddress addr)}}
        :else {:ok? true}))
    {:ok? true}))

(def ^:dynamic *hop-resolution-cache*
  "Per-hop cache of validated DNS results, bound on the thread executing a
  hop. HC5's DnsResolver consults it so a HEAD -> GET fallback within the same
  hop reuses the already validated addresses instead of resolving twice.
  Never shared across hops or requests."
  nil)

(defn- pinning-dns-resolver
  "A DnsResolver that resolves and validates every address at connect time.
  Any blocked or empty answer throws UnknownHostException before a socket is
  opened. The blocked address is recorded in `blocked-log` so the caller can
  surface a precise `:ssrf/blocked-ip` error."
  [resolver opts blocked-log]
  (reify DnsResolver
    (resolve [_ host]
      (let [host (str host)
            cache *hop-resolution-cache*
            cached (when cache (get @cache host))
            res (if cached
                  cached
                  (let [r (try
                            (if (ip/parse-ip host)
                              (let [addr (literal-inet-address host)]
                                (if addr
                                  {:ok? true :addresses [addr]}
                                  {:ok? false :message "unparseable IP literal"}))
                              (resolve-host resolver host))
                            (catch Throwable t
                              {:ok? false :message (or (.getMessage t) "resolver failure")}))]
                    (when (and cache
                               (:ok? r)
                               (not-any? #(address-blocked? % opts) (:addresses r)))
                      (swap! cache assoc host r))
                    r))]
        (if-not (:ok? res)
          (throw (UnknownHostException. (str "DNS resolution failed for " host)))
          (if-let [^InetAddress bad (first (filter #(address-blocked? % opts) (:addresses res)))]
            (do
              (swap! blocked-log assoc host {:address (.getHostAddress bad)})
              (throw (UnknownHostException.
                      (str "blocked non-public destination " host " -> " (.getHostAddress bad)))))
            (into-array InetAddress (:addresses res))))))
    (resolveCanonicalHostname [_ host] (str host))))

(defn- no-connection-reuse
  "ConnectionReuseStrategy that never reuses a connection. Each hop opens a
  fresh connection, which means every hop goes through the pinning DnsResolver
  exactly once and never inherits a previously validated socket."
  []
  (reify ConnectionReuseStrategy
    (keepAlive [_ _request _response _context] false)))

;; ---------------------------------------------------------------------------
;; Client construction
;; ---------------------------------------------------------------------------

(defn make-client
  "Create an SSRF-safe client.

  Options (all optional):
    :resolver                  (fn [host] -> seq of InetAddress or IP-literal
                               strings). Defaults to InetAddress/getAllByName.
    :max-redirects             5
    :budget-ms                 5000   total wall-clock budget per call
    :hop-timeout-ms            2000   connect / response timeout per hop
    :max-response-bytes        65536  body cap; larger bodies are truncated
    :max-location-length       2048
    :max-connections           16
    :user-agent                \"qrsl-ssrf/0.1\"
    :allow-loopback?           false  test-only: exempts 127.0.0.1 and ::1
    :allow-addresses           #{}    test-only: set of IP-literal strings to
                               exempt from the blocklist
    :allow-public-transition?  false  allow 6to4 with a global embedded IPv4"
  ([] (make-client {}))
  ([opts]
   (let [opts (merge defaults opts)
         allow-addrs (mapv (fn [x]
                             (cond
                               (instance? InetAddress x) x
                               (string? x) (or (literal-inet-address x)
                                               (throw (ex-info (str "invalid :allow-addresses literal " x)
                                                               {:type ::invalid-option})))
                               :else (throw (ex-info "invalid :allow-addresses entry"
                                                     {:type ::invalid-option :value x}))))
                           (:allow-addresses opts))
         opts (assoc opts :allow-addresses allow-addrs)
         resolver (:resolver opts)
         blocked-log (atom {})
         dns-resolver (pinning-dns-resolver resolver opts blocked-log)
         hop-timeout (long (:hop-timeout-ms opts))
         conn-config (-> (ConnectionConfig/custom)
                         (.setConnectTimeout (Timeout/ofMilliseconds hop-timeout))
                         (.setSocketTimeout (Timeout/ofMilliseconds hop-timeout))
                         (.build))
         socket-config (-> (SocketConfig/custom)
                           (.setSoTimeout (Timeout/ofMilliseconds hop-timeout))
                           (.setTcpNoDelay true)
                           (.build))
         conn-manager (-> (PoolingHttpClientConnectionManagerBuilder/create)
                          (.setDnsResolver dns-resolver)
                          (.setDefaultConnectionConfig conn-config)
                          (.setDefaultSocketConfig socket-config)
                          (.setMaxConnTotal (int (:max-connections opts)))
                          (.setMaxConnPerRoute (int (:max-connections opts)))
                          (.build))
         default-request-config (-> (RequestConfig/custom)
                                    (.setRedirectsEnabled false)
                                    (.setContentCompressionEnabled false)
                                    (.setHardCancellationEnabled true)
                                    (.setConnectionRequestTimeout (Timeout/ofMilliseconds hop-timeout))
                                    (.setResponseTimeout (Timeout/ofMilliseconds hop-timeout))
                                    (.build))
         http-client (-> (HttpClientBuilder/create)
                         (.setConnectionManager conn-manager)
                         (.disableRedirectHandling)
                         (.disableAutomaticRetries)
                         (.disableCookieManagement)
                         (.disableContentCompression)
                         (.disableAuthCaching)
                         (.setConnectionReuseStrategy (no-connection-reuse))
                         (.setDefaultRequestConfig default-request-config)
                         (.setUserAgent ^String (:user-agent opts))
                         (.build))
         executor (Executors/newVirtualThreadPerTaskExecutor)]
     {:client http-client
      :conn-manager conn-manager
      :executor executor
      :opts opts
      :resolver resolver
      :blocked-log blocked-log})))

(defn close!
  "Close the HTTP client and its executor. Idempotent; returns true."
  [client]
  (when-let [^ExecutorService ex (:executor client)]
    (.shutdownNow ex))
  (when-let [^CloseableHttpClient c (:client client)]
    (try (.close c) (catch Exception _ nil)))
  true)

;; ---------------------------------------------------------------------------
;; Request/response plumbing
;; ---------------------------------------------------------------------------

(defn- normalize-request-headers [headers]
  (into {}
        (comp (map (fn [[k v]] [(str/lower-case (name k)) (str v)]))
              (remove (fn [[k _]] (contains? forbidden-request-headers k))))
        (or headers {})))

(defn- headers->map [headers]
  (reduce (fn [m ^Header h]
            (let [k (str/lower-case (.getName h))
                  v (.getValue h)]
              (if (contains? m k)
                (update m k str ", " v)
                (assoc m k v))))
          {}
          (seq headers)))

(defn- build-request ^HttpUriRequestBase [^HttpUriRequestBase req headers]
  (doseq [[k v] headers]
    (.setHeader ^HttpMessage req (str k) (str v)))
  (.setHeader ^HttpMessage req "Accept-Encoding" "identity")
  (.setHeader ^HttpMessage req "Connection" "close")
  req)

(defn- make-hop-request ^HttpUriRequestBase [^URI uri method headers timeout-ms]
  (let [req (HttpUriRequestBase. method uri)]
    (build-request req headers)
    (.setConfig req (-> (RequestConfig/custom)
                        (.setRedirectsEnabled false)
                        (.setContentCompressionEnabled false)
                        (.setHardCancellationEnabled true)
                        (.setConnectionRequestTimeout (Timeout/ofMilliseconds (long timeout-ms)))
                        (.setConnectTimeout (Timeout/ofMilliseconds (long timeout-ms)))
                        (.setResponseTimeout (Timeout/ofMilliseconds (long timeout-ms)))
                        (.build)))
    req))

(defn- read-bounded
  "Read at most `max-bytes` from the entity. Returns
  {:ok? true :bytes ... :truncated? bool} or {:ok? false :error :budget} or
  {:ok? false :error :io :message ...}."
  [^HttpEntity entity max-bytes deadline-ms]
  (let [limit (max 0 (long max-bytes))]
    (if (nil? entity)
      {:ok? true :bytes (byte-array 0) :truncated? false}
      (try
        (let [in (.getContent entity)
              out (ByteArrayOutputStream.)
              buf (byte-array 8192)]
          (if (nil? in)
            {:ok? true :bytes (byte-array 0) :truncated? false}
            (let [res
                  (loop [total 0]
                    (if (>= (System/currentTimeMillis) deadline-ms)
                      {:ok? false :error :budget}
                      (let [n (.read in buf)]
                        (cond
                          (neg? n) {:ok? true :bytes (.toByteArray out) :truncated? false}
                          (> (+ total n) limit) (do
                                                  (when (> limit total)
                                                    (.write out buf 0 (int (- limit total))))
                                                  {:ok? true :bytes (.toByteArray out) :truncated? true})
                          :else (do
                                  (.write out buf 0 (int n))
                                  (recur (+ total n)))))))]
              (try (.close in) (catch Exception _ nil))
              res)))
        (catch IOException e
          {:ok? false :error :io :message (or (.getMessage e) "I/O error")})))))

(defn- handle-response
  "Runs inside the HttpClient response handler. Verifies the peer address
  first, then reads (bounded) or discards the entity."
  [^HttpContext ctx ^ClassicHttpResponse resp _client opts method deadline-ms resolve-only?]
  (let [^HttpClientContext ctx (HttpClientContext/castOrCreate ctx)
        ^EndpointDetails ep (.getEndpointDetails ctx)
        remote (when ep (.getRemoteAddress ep))
        ^InetAddress inet (cond
               (instance? InetSocketAddress remote) (.getAddress ^InetSocketAddress remote)
               (instance? InetAddress remote) remote
               :else nil)]
    (cond
      (nil? inet)
      {:peer-blocked true :reason :missing-endpoint-details}

      (address-blocked? inet opts)
      {:peer-blocked true :address (.getHostAddress inet)}

      :else
      (let [status (.getCode resp)
            hdrs (headers->map (.getHeaders resp))
            location (some-> (.getFirstHeader resp "Location") .getValue)
            ^HttpEntity entity (.getEntity resp)
            read-body? (and (not resolve-only?)
                            (not= "HEAD" method)
                            (not (contains? redirect-statuses status)))]
        (if read-body?
          (let [r (read-bounded entity (:max-response-bytes opts) deadline-ms)]
            (cond
              (:ok? r)
              {:status status
               :headers hdrs
               :location location
               :body (String. ^bytes (:bytes r) StandardCharsets/UTF_8)
               :truncated? (:truncated? r)
               :peer-address (.getHostAddress inet)
               :method method}

              (= :budget (:error r))
              {:budget-exhausted true}

              :else
              {:io-error (:message r)}))
          (do
            (when entity
              (try (.close entity) (catch Exception _ nil)))
            {:status status
             :headers hdrs
             :location location
             :body ""
             :truncated? false
             :peer-address (.getHostAddress inet)
             :method method}))))))

(defn- cause-chain [^Throwable t]
  (loop [t t acc []]
    (if (or (nil? t) (some #(identical? % t) acc))
      acc
      (recur (.getCause t) (conj acc t)))))

(defn- budget-exception? [t]
  (and (instance? clojure.lang.ExceptionInfo t)
       (= ::budget (:type (ex-data t)))))

(defn- classify-failure [^Throwable t host blocked-log deadline-ms]
  (let [chain (cause-chain t)
        blocked-info (get @blocked-log host)
        unknown-host? (some #(instance? UnknownHostException %) chain)
        socket-timeout? (some #(instance? SocketTimeoutException %) chain)
        message (when-let [^Throwable root (first chain)]
                  (.getMessage root))]
    (cond
      (some budget-exception? chain)
      {:code :ssrf/budget-exhausted :message "request budget exhausted"}

      blocked-info
      {:code :ssrf/blocked-ip
       :message (str "blocked non-public destination " host " -> " (:address blocked-info))
       :address (:address blocked-info)}

      unknown-host?
      {:code :ssrf/dns-failure :message (str "DNS resolution failed for " host)}

      socket-timeout?
      (if (>= (System/currentTimeMillis) (- (long deadline-ms) 5))
        {:code :ssrf/budget-exhausted :message "request budget exhausted"}
        {:code :ssrf/timeout :message "hop timed out"})

      (and message (str/includes? message "blocked non-public destination"))
      {:code :ssrf/blocked-ip :message message}

      :else
      {:code :ssrf/connection-failed
       :message (let [m (or message (.getName (class (first chain))))]
                  (if (> (count m) 300) (str (subs m 0 300) "…") m))})))

(defn- execute-hop
  "Execute one HTTP request for one hop. Returns
  {:ok? true :response {...}} or {:ok? false :error {...}}.
  `hop-cache` is the per-hop DNS cache (see *hop-resolution-cache*)."
  [client cur method headers deadline-ms resolve-only? hop-cache]
  (let [opts (:opts client)
        now (System/currentTimeMillis)
        remaining (- deadline-ms now)
        host (:host cur)]
    (if (<= remaining 0)
      {:ok? false :error {:code :ssrf/budget-exhausted
                          :message (str "resolution budget exhausted (" (:budget-ms opts) "ms)")}}
      (let [_ (swap! (:blocked-log client) dissoc host)
            timeout-ms (int (max 1 (min (long (:hop-timeout-ms opts)) remaining)))
            req (make-hop-request (:uri cur) method headers timeout-ms)
            ctx (HttpClientContext/create)
            handler (reify HttpClientResponseHandler
                      (handleResponse [_ resp]
                        (let [^ClassicHttpResponse r resp]
                          (handle-response ctx r client opts method deadline-ms resolve-only?))))
            executor ^ExecutorService (:executor client)
            fut (try
                  (.submit executor
                           ^Callable (fn []
                                       (binding [*hop-resolution-cache* hop-cache]
                                         (.execute ^CloseableHttpClient (:client client)
                                                   ^ClassicHttpRequest req
                                                   ^HttpContext ctx
                                                   ^HttpClientResponseHandler handler))))
                  (catch Exception e
                    (throw (ex-info "submit failed" {:type ::submit} e))))]
        (try
          (let [res (.get ^Future fut (long remaining) TimeUnit/MILLISECONDS)]
            (cond
              (::budget res) {:ok? false :error {:code :ssrf/budget-exhausted :message "request budget exhausted"}}
              (:budget-exhausted res) {:ok? false :error {:code :ssrf/budget-exhausted :message "request budget exhausted"}}
              (:io-error res) {:ok? false :error {:code :ssrf/connection-failed :message (:io-error res)}}
              (:peer-blocked res) {:ok? false
                                   :error {:code :ssrf/peer-blocked-ip
                                           :message (if-let [a (:address res)]
                                                      (str "connected peer address " a " is blocked")
                                                      "connected peer address could not be verified")
                                           :address (:address res)
                                           :reason (:reason res)}}
              :else {:ok? true :response res}))
          (catch TimeoutException _
            (try (.cancel ^HttpUriRequestBase req) (catch Exception _ nil))
            (.cancel ^Future fut true)
            {:ok? false :error {:code :ssrf/budget-exhausted
                                :message (str "request exceeded budget (" (:budget-ms opts) "ms)")}})
          (catch ExecutionException e
            {:ok? false :error (classify-failure (or (.getCause e) e) host (:blocked-log client) deadline-ms)})
          (catch Exception e
            {:ok? false :error (classify-failure e host (:blocked-log client) deadline-ms)}))))))

(defn- execute-hop-with-fallback
  "For `resolve-redirects`, a HEAD that receives 405/501 is retried with GET
  (destination resolution only, body discarded). Both attempts share one
  per-hop DNS cache, so the hop still performs a single DNS resolution."
  [client cur method headers deadline-ms resolve-only?]
  (let [hop-cache (atom {})
        r (execute-hop client cur method headers deadline-ms resolve-only? hop-cache)]
    (if (and (:ok? r)
             resolve-only?
             (= "HEAD" method)
             (contains? #{405 501} (get-in r [:response :status])))
      (execute-hop client cur "GET" headers deadline-ms true hop-cache)
      r)))

(defn- next-method [status method]
  (cond
    (= status 303) (if (= method "HEAD") "HEAD" "GET")
    (and (contains? #{301 302} status) (not (contains? #{"GET" "HEAD"} method))) "GET"
    :else method))

(defn- error-result [code message hops final-url extra]
  (merge {:ok? false
          :error (merge {:code code :message message :hop (inc (count hops))} extra)
          :hops hops
          :final-url final-url}))

(defn- run-request
  "Shared engine for `request` (mode :request) and `resolve-redirects`
  (mode :resolve-redirects). Returns a structured result and never throws for
  network, DNS, validation or timeout failures."
  [client opts mode]
  (let [base-opts (:opts client)
        call-opts (merge base-opts opts)
        parsed-res (url/parse-url (:url call-opts))]
    (if-not (:ok? parsed-res)
      (error-result (get-in parsed-res [:error :code])
                    (get-in parsed-res [:error :message])
                    []
                    nil
                    {})
      (let [start-ms (System/currentTimeMillis)
            deadline (+ start-ms (long (:budget-ms call-opts)))
            max-redirects (long (:max-redirects call-opts))
            follow? (if (= mode :resolve-redirects)
                      true
                      (boolean (:follow-redirects? call-opts)))
            initial-headers (normalize-request-headers (:headers call-opts))
            initial-method (if (= mode :resolve-redirects)
                             "HEAD"
                             (let [m (or (:method call-opts) :get)]
                               (str/upper-case (if (keyword? m) (name m) (str m)))))
            allow-opts call-opts]
        (loop [cur (:url parsed-res)
               hops []
               redirects 0
               headers initial-headers
               method initial-method
               visited #{}]
          (let [href (:href cur)
                done-hops hops
                hop-no (inc (count hops))]
            (cond
              (contains? visited href)
              (error-result :ssrf/redirect-loop
                            (str "redirect loop at " href)
                            hops href {})

              (<= (- deadline (System/currentTimeMillis)) 0)
              (error-result :ssrf/budget-exhausted
                            (str "resolution budget exhausted (" (:budget-ms call-opts) "ms)")
                            hops href {})

              :else
              (let [gate (check-literal-host allow-opts (:host cur) (:ip cur))]
                (if-not (:ok? gate)
                  (let [e (:error gate)]
                    {:ok? false
                     :error (merge e {:hop hop-no :url href :host (:host cur)})
                     :hops (conj done-hops {:url href :status nil :method method :blocked true})
                     :final-url href})
                  (let [attempt (execute-hop-with-fallback client cur method headers deadline (= mode :resolve-redirects))]
                    (if-not (:ok? attempt)
                      (let [e (:error attempt)]
                        {:ok? false
                         :error (merge e {:hop hop-no :url href :host (:host cur)})
                         :hops (conj done-hops {:url href :status nil :method method
                                                :blocked (= (:code e) :ssrf/blocked-ip)
                                                :peer-blocked (= (:code e) :ssrf/peer-blocked-ip)})
                         :final-url href})
                      (let [resp (:response attempt)
                            status (:status resp)
                            hop-map {:url href
                                     :status status
                                     :method (:method resp)
                                     :peer-ip (:peer-address resp)
                                     :truncated? (:truncated? resp)}
                            hops' (conj done-hops hop-map)
                            location (:location resp)
                            redirect? (and follow? (contains? redirect-statuses status) (some? location))
                            result-base {:ok? true
                                         :status status
                                         :final-url href
                                         :hops hops'
                                         :headers (:headers resp)}
                            result-body (if (= mode :request)
                                          {:body (:body resp) :truncated? (:truncated? resp)}
                                          {})]
                        (if-not redirect?
                          (merge result-base result-body)
                          (let [res (url/resolve-location cur location)]
                            (if-not (:ok? res)
                              {:ok? false
                               :error (merge (:error res)
                                             {:hop (inc (count hops')) :url href :host (:host cur)})
                               :hops hops'
                               :final-url href}
                              (let [next-url (:url res)
                                    next-href (:href next-url)]
                                (cond
                                  (contains? visited next-href)
                                  (error-result :ssrf/redirect-loop
                                                (str "redirect loop at " next-href)
                                                hops' href {})

                                  (>= redirects max-redirects)
                                  (error-result :ssrf/too-many-redirects
                                                (str "maximum redirects exceeded (" max-redirects ")")
                                                hops' href {:redirects redirects
                                                            :hop (count hops')})

                                  :else
                                  (let [cross? (not (url/same-origin? cur next-url))
                                        headers' (if cross? (url/strip-sensitive-headers headers) headers)
                                        method' (next-method status (:method resp))]
                                    (recur next-url
                                           hops'
                                           (inc redirects)
                                           headers'
                                           method'
                                           (conj visited href))))))))))))))))))))

;; ---------------------------------------------------------------------------
;; Public API
;; ---------------------------------------------------------------------------

(defn- coerce-opts [opts-or-url]
  (cond
    (string? opts-or-url) {:url opts-or-url}
    (map? opts-or-url) opts-or-url
    :else {:url opts-or-url}))

(defn request
  "Perform a bounded, SSRF-safe HTTP request.

  `opts` may be a URL string or a map with:
    :url                  (required) http/https URL
    :method               :get (default) or :head
    :headers              map of request headers
    :max-redirects        override client default
    :budget-ms            override client default
    :max-response-bytes   override client default
    :follow-redirects?    default true

  Returns on success:
    {:ok? true :status 200 :final-url \"…\" :hops [...] :headers {...}
     :body \"…\" :truncated? false}

  Returns on failure:
    {:ok? false
     :error {:code :ssrf/blocked-ip :message \"…\" :hop 1 :url \"…\"}
     :hops [...] :final-url \"…\"}

  Never throws for network, DNS, validation or timeout failures."
  ([client opts-or-url] (run-request client (coerce-opts opts-or-url) :request))
  ([client url opts] (run-request client (assoc (coerce-opts opts) :url url) :request)))

(defn resolve-redirects
  "Resolve a URL to its final destination without downloading bodies.

  Uses HEAD for every hop and retries with GET (body discarded) when a hop
  answers 405/501, matching the QRSL resolver contract. Returns the same
  structured shape as `request` (without `:body`)."
  ([client opts-or-url] (run-request client (coerce-opts opts-or-url) :resolve-redirects))
  ([client url opts] (run-request client (assoc (coerce-opts opts) :url url) :resolve-redirects)))
