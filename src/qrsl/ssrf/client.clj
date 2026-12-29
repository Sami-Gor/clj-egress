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
  DNS, validation or timeout failures, including calls made after `close!`."
  (:require [clojure.string :as str]
            [qrsl.ssrf.ip :as ip]
            [qrsl.ssrf.url :as url])
  (:import (java.io ByteArrayOutputStream IOException)
           (java.net InetAddress InetSocketAddress SocketTimeoutException
                     UnknownHostException URI)
           (java.nio.charset StandardCharsets)
           (java.util Locale)
           (java.util.concurrent Callable ExecutionException ExecutorService
                                 Executors Future RejectedExecutionException
                                 TimeUnit TimeoutException)
           (org.apache.hc.client5.http DnsResolver)
           (org.apache.hc.client5.http.classic.methods HttpUriRequestBase)
           (org.apache.hc.client5.http.config ConnectionConfig RequestConfig)
           (org.apache.hc.client5.http.impl.classic CloseableHttpClient
                                                    HttpClientBuilder)
           (org.apache.hc.client5.http.impl.io ManagedHttpClientConnectionFactory
                                              PoolingHttpClientConnectionManagerBuilder)
           (org.apache.hc.client5.http.protocol HttpClientContext)
           (org.apache.hc.core5.http ClassicHttpRequest ClassicHttpResponse
                                    ConnectionReuseStrategy EndpointDetails
                                    HttpEntity Header HttpMessage)
           (org.apache.hc.core5.http.config Http1Config)
           (org.apache.hc.core5.http.io HttpClientResponseHandler SocketConfig)
           (org.apache.hc.core5.http.protocol HttpContext)
           (org.apache.hc.core5.util Timeout)))

;; ---------------------------------------------------------------------------
;; Defaults and small helpers
;; ---------------------------------------------------------------------------

(def defaults
  {:max-redirects 5
   :budget-ms 5000
   :hop-timeout-ms 2000
   :max-response-bytes 65536
   :max-connections 16
   :user-agent "qrsl-ssrf/0.1"
   :allow-loopback? false
   :allow-public-transition? false
   :follow-redirects? true
   :headers {}})

(def ^:private redirect-statuses #{301 302 303 307 308})

(def ^:private http1-max-header-count 100)
(def ^:private http1-max-line-length 8192)

(def ^:private allowed-call-options
  "Keys a caller may override per request. Instance-level security options
  (`:allow-loopback?`, `:allow-addresses`, `:resolver`, ...) are intentionally
  not per-call overridable."
  #{:url :method :headers :max-redirects :budget-ms :max-response-bytes
    :hop-timeout-ms :follow-redirects?})

(def ^:private forbidden-request-headers
  "Headers the caller may not override: framing, routing and compression
  negotiation are owned by the client."
  #{"host" "content-length" "connection" "transfer-encoding" "upgrade"
    "proxy-connection" "te" "trailer" "accept-encoding"})

(def ^:private header-name-re
  "RFC 9110 token for header field names (no whitespace allowed)."
  #"^[!#$%&'*+\-.^_|~0-9A-Za-z]+$")

(defn- lower-case
  "Locale-independent lower-case (immune to tr-TR dotless-i surprises)."
  ^String [s]
  (.toLowerCase ^String (str s) Locale/ROOT))

(defn- upper-case
  "Locale-independent upper-case."
  ^String [s]
  (.toUpperCase ^String (str s) Locale/ROOT))

(defn- saturating-add
  "Add two longs without overflow, clamping at Long/MAX_VALUE."
  [a b]
  (let [s (+ (bigint a) (bigint b))]
    (if (> s Long/MAX_VALUE)
      Long/MAX_VALUE
      (long s))))

(defn- clamp-int-ms
  "Clamp a millisecond value to a positive int-range value for socket/request
  timeouts."
  [v]
  (max 1 (min (long v) (long Integer/MAX_VALUE))))

;; ---------------------------------------------------------------------------
;; Option validation helpers
;; ---------------------------------------------------------------------------

(defn- opt-error [code message]
  {:ok? false :error {:code code :message message}})

(defn- invalid-option [message]
  (opt-error :ssrf/invalid-option message))

(defn- check-positive-long [k v]
  (if (and (integer? v) (pos? v))
    {:ok? true
     :value (let [b (bigint v)]
              (if (> b Long/MAX_VALUE) Long/MAX_VALUE (long b)))}
    (invalid-option (str k " must be a positive integer"))))

(defn- check-nonneg-long [k v]
  (if (and (integer? v) (not (neg? v)))
    {:ok? true
     :value (let [b (bigint v)]
              (if (> b Long/MAX_VALUE) Long/MAX_VALUE (long b)))}
    (invalid-option (str k " must be a non-negative integer"))))

(defn- check-boolean [k v]
  (if (instance? Boolean v)
    {:ok? true :value v}
    (invalid-option (str k " must be a boolean"))))

(defn- check-string [k v]
  (if (string? v)
    {:ok? true :value v}
    (invalid-option (str k " must be a string"))))

(defn- check-int-range [k v lo hi]
  (if (and (integer? v) (<= lo v hi))
    {:ok? true :value (int v)}
    (invalid-option (str k " must be an integer between " lo " and " hi))))

(defn- check-resolver [v]
  (if (or (nil? v)
          (ifn? v)
          (instance? java.util.function.Function v))
    {:ok? true :value v}
    (invalid-option ":resolver must be an IFn or java.util.function.Function")))

(declare normalize-request-headers)

(defn- require-ok
  "Unwrap a validation result or throw a clear ex-info at client construction."
  [check]
  (if (:ok? check)
    (:value check)
    (let [e (:error check)]
      (throw (ex-info (:message e)
                      (merge {:type ::invalid-option} e))))))

;; ---------------------------------------------------------------------------
;; Address helpers
;; ---------------------------------------------------------------------------

(defn- literal-inet-address
  "Build an InetAddress from an IP literal only (never performs DNS).
  Returns nil for hostnames or malformed literals."
  ^InetAddress [s]
  (when-let [b (ip/address-bytes s)]
    (InetAddress/getByAddress ^String s ^bytes b)))

(defn- canonical-host-key [host]
  (let [h (str host)
        h (if (and (str/starts-with? h "[") (str/ends-with? h "]"))
            (subs h 1 (dec (count h)))
            h)]
    (if-let [p (ip/parse-ip h)]
      (if (vector? p) (ip/format-ipv6 p) (ip/format-ipv4 p))
      (lower-case h))))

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
  `resolver` is validated at construction; nil means the system resolver.
  Returns {:ok? true :addresses [...]} or {:ok? false :message ...}."
  [resolver host]
  (try
    (let [raw (cond
                (instance? java.util.function.Function resolver)
                (.apply ^java.util.function.Function resolver host)

                (ifn? resolver)
                (resolver host)

                :else
                (seq (InetAddress/getAllByName ^String host)))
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

(def ^:dynamic *hop-blocked-info*
  "Per-hop atom recording the blocked address reported by the pinning
  DnsResolver for the current hop, if any. Bound on the executing thread for
  the duration of one hop; never shared across requests."
  nil)

(defn- pinning-dns-resolver
  "A DnsResolver that resolves and validates every address at connect time.
  Any blocked or empty answer throws UnknownHostException before a socket is
  opened. A blocked address is recorded in *hop-blocked-info* so the caller
  can surface a precise `:ssrf/blocked-ip` error for this hop only."
  [resolver opts]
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
              (when-let [blk *hop-blocked-info*]
                (reset! blk {:host (canonical-host-key host)
                             :address (.getHostAddress bad)}))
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
                               strings). Accepts any IFn (including Vars and
                               `reify IFn`) or java.util.function.Function.
                               Defaults to InetAddress/getAllByName.
    :max-redirects             5
    :budget-ms                 5000   total wall-clock budget per call
    :hop-timeout-ms            2000   absolute per-hop wall-clock deadline
    :max-response-bytes        65536  body cap; larger bodies are truncated
    :max-connections           16
    :user-agent                \"qrsl-ssrf/0.1\"
    :allow-loopback?           false  test-only: exempts 127.0.0.1 and ::1
    :allow-addresses           #{}    test-only: set of IP-literal strings to
                               exempt from the blocklist
    :allow-public-transition?  false  allow 6to4 with a global embedded IPv4

  Throws a clear ex-info (type ::invalid-option) for invalid construction
  arguments. Per-request calls never throw; see `request`."
  ([] (make-client {}))
  ([opts]
   (when-not (or (nil? opts) (map? opts))
     (throw (ex-info "options must be a map"
                     {:type ::invalid-option :code :ssrf/invalid-option})))
   (let [merged (merge defaults (or opts {}))
         budget (require-ok (check-positive-long :budget-ms (:budget-ms merged)))
         hop-timeout (require-ok (check-positive-long :hop-timeout-ms (:hop-timeout-ms merged)))
         max-redirects (require-ok (check-nonneg-long :max-redirects (:max-redirects merged)))
         max-response-bytes (require-ok (check-nonneg-long :max-response-bytes (:max-response-bytes merged)))
         max-connections (require-ok (check-int-range :max-connections (:max-connections merged)
                                                      1 Integer/MAX_VALUE))
         user-agent (require-ok (check-string :user-agent (:user-agent merged)))
         follow-redirects? (require-ok (check-boolean :follow-redirects? (:follow-redirects? merged)))
         allow-loopback? (require-ok (check-boolean :allow-loopback? (:allow-loopback? merged)))
         allow-public-transition? (require-ok (check-boolean :allow-public-transition? (:allow-public-transition? merged)))
         resolver (require-ok (check-resolver (:resolver merged)))
         headers-check (normalize-request-headers (:headers merged))
         _ (when-not (:ok? headers-check)
             (throw (ex-info (get-in headers-check [:error :message])
                             (merge {:type ::invalid-option} (:error headers-check)))))
         allow-addresses-raw (:allow-addresses merged)
         _ (when-not (or (nil? allow-addresses-raw)
                         (sequential? allow-addresses-raw)
                         (set? allow-addresses-raw))
             (throw (ex-info ":allow-addresses must be a collection of IP literals or InetAddress values"
                             {:type ::invalid-option :code :ssrf/invalid-option})))
         allow-addresses (mapv (fn [x]
                                 (cond
                                   (instance? InetAddress x) x
                                   (string? x) (or (literal-inet-address x)
                                                   (throw (ex-info (str "invalid :allow-addresses literal " x)
                                                                   {:type ::invalid-option :code :ssrf/invalid-option})))
                                   :else (throw (ex-info "invalid :allow-addresses entry"
                                                         {:type ::invalid-option :code :ssrf/invalid-option :value x}))))
                               (or allow-addresses-raw []))
         opts (assoc merged
                     :budget-ms budget
                     :hop-timeout-ms hop-timeout
                     :max-redirects max-redirects
                     :max-response-bytes max-response-bytes
                     :max-connections max-connections
                     :user-agent user-agent
                     :follow-redirects? follow-redirects?
                     :allow-loopback? allow-loopback?
                     :allow-public-transition? allow-public-transition?
                     :resolver resolver
                     :headers (:headers headers-check)
                     :allow-addresses allow-addresses)
         dns-resolver (pinning-dns-resolver resolver opts)
         conn-timeout-ms (clamp-int-ms hop-timeout)
         conn-config (-> (ConnectionConfig/custom)
                         (.setConnectTimeout (Timeout/ofMilliseconds (long conn-timeout-ms)))
                         (.setSocketTimeout (Timeout/ofMilliseconds (long conn-timeout-ms)))
                         (.build))
         socket-config (-> (SocketConfig/custom)
                           (.setSoTimeout (Timeout/ofMilliseconds (long conn-timeout-ms)))
                           (.setTcpNoDelay true)
                           (.build))
         http1-config (-> (Http1Config/custom)
                          (.setMaxHeaderCount (int http1-max-header-count))
                          (.setMaxLineLength (int http1-max-line-length))
                          (.build))
         conn-factory (-> (ManagedHttpClientConnectionFactory/builder)
                          (.http1Config http1-config)
                          (.build))
         conn-manager (-> (PoolingHttpClientConnectionManagerBuilder/create)
                          (.setConnectionFactory conn-factory)
                          (.setDnsResolver dns-resolver)
                          (.setDefaultConnectionConfig conn-config)
                          (.setDefaultSocketConfig socket-config)
                          (.setMaxConnTotal (int max-connections))
                          (.setMaxConnPerRoute (int max-connections))
                          (.build))
         default-request-config (-> (RequestConfig/custom)
                                    (.setRedirectsEnabled false)
                                    (.setContentCompressionEnabled false)
                                    (.setHardCancellationEnabled true)
                                    (.setConnectionRequestTimeout (Timeout/ofMilliseconds (long conn-timeout-ms)))
                                    (.setResponseTimeout (Timeout/ofMilliseconds (long conn-timeout-ms)))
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
                         (.setUserAgent ^String user-agent)
                         (.build))
         executor (Executors/newVirtualThreadPerTaskExecutor)]
     {:client http-client
      :conn-manager conn-manager
      :executor executor
      :opts opts
      :resolver resolver
      :closed (atom false)})))

(defn close!
  "Close the HTTP client and its executor. Idempotent; returns true."
  [client]
  (when-let [closed (:closed client)]
    (reset! closed true))
  (when-let [^ExecutorService ex (:executor client)]
    (.shutdownNow ex))
  (when-let [^CloseableHttpClient c (:client client)]
    (try (.close c) (catch Exception _ nil)))
  true)

;; ---------------------------------------------------------------------------
;; Request/response plumbing
;; ---------------------------------------------------------------------------

(defn- header-name
  "Return a header name string for a string or keyword key, or nil."
  [k]
  (cond
    (string? k) k
    (keyword? k) (if-let [ns-part (namespace k)]
                   (str ns-part "/" (name k))
                   (name k))
    :else nil))

(defn- normalize-request-headers
  "Validate and normalize caller-supplied headers.

  Returns `{:ok? true :headers {lowercase-name string-value}}` or
  `{:ok? false :error {:code :ssrf/invalid-header …}}`. Header names must be
  RFC 9110 tokens (no leading/trailing whitespace); values must be strings.
  Forbidden framing/routing headers are dropped after validation."
  [headers]
  (cond
    (nil? headers)
    {:ok? true :headers {}}

    (not (map? headers))
    (opt-error :ssrf/invalid-header "headers must be a map of names to string values")

    :else
    (let [entries (vec headers)
          bad (some (fn [[k v]]
                      (let [n (header-name k)]
                        (when (or (nil? n)
                                  (not (string? v))
                                  (not (re-matches header-name-re n)))
                          [k v])))
                    entries)]
      (if bad
        (opt-error :ssrf/invalid-header
                   (str "invalid header name or value: " (pr-str (first bad))))
        {:ok? true
         :headers (into {}
                        (comp (map (fn [[k v]] [(lower-case (header-name k)) v]))
                              (remove (fn [[k _]] (contains? forbidden-request-headers k))))
                        entries)}))))

(defn- normalize-method
  "Allowlist the HTTP method to GET or HEAD (keywords or strings).
  Returns {:ok? true :value \"GET\"|\"HEAD\"} or an :ssrf/invalid-method error."
  [m]
  (let [s (cond
            (nil? m) "GET"
            (and (keyword? m) (nil? (namespace m))) (name m)
            (string? m) m
            :else nil)]
    (if (nil? s)
      (opt-error :ssrf/invalid-method "method must be :get, :head, \"GET\" or \"HEAD\"")
      (let [u (upper-case s)]
        (if (contains? #{"GET" "HEAD"} u)
          {:ok? true :value u}
          (opt-error :ssrf/invalid-method (str "unsupported method: " (pr-str m))))))))

(defn- headers->map [headers]
  (reduce (fn [m ^Header h]
            (let [k (lower-case (.getName h))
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
  {:ok? true :bytes ... :truncated? bool} or {:ok? false :error :deadline} or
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
                    (if (>= (System/currentTimeMillis) (long deadline-ms))
                      {:ok? false :error :deadline}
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
  first, then reads (bounded) or discards the entity. `opts` is the effective
  per-call options map (instance options merged with whitelisted call opts)."
  [^HttpContext ctx ^ClassicHttpResponse resp opts method hop-deadline budget-deadline resolve-only?]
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
          (let [r (read-bounded entity (:max-response-bytes opts) hop-deadline)]
            (cond
              (:ok? r)
              {:status status
               :headers hdrs
               :location location
               :body (String. ^bytes (:bytes r) StandardCharsets/UTF_8)
               :truncated? (:truncated? r)
               :peer-address (.getHostAddress inet)
               :method method}

              (= :deadline (:error r))
              {:deadline-exceeded true
               :budget-limited? (>= (long hop-deadline) (long budget-deadline))}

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

(defn- classify-failure
  [^Throwable t host blocked-info budget-deadline hop-deadline]
  (let [chain (cause-chain t)
        blk (when blocked-info @blocked-info)
        blocked-info (when (and blk (= (:host blk) (canonical-host-key host))) blk)
        unknown-host? (some #(instance? UnknownHostException %) chain)
        socket-timeout? (some #(instance? SocketTimeoutException %) chain)
        message (when-let [^Throwable root (first chain)]
                  (.getMessage root))
        budget-limited? (>= (long hop-deadline) (long budget-deadline))]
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
      (if budget-limited?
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
  `call-opts` is the effective per-call options map; `hop-cache` is the
  per-hop DNS cache (see *hop-resolution-cache*). `hop-deadline` is the
  absolute per-hop deadline (min(budget-deadline, hop start + :hop-timeout-ms)),
  computed once per hop so a HEAD -> GET fallback cannot extend it."
  [client call-opts cur method headers budget-deadline hop-deadline resolve-only? hop-cache]
  (let [now (System/currentTimeMillis)
        remaining-budget (- (long budget-deadline) now)
        remaining-hop (- (long hop-deadline) now)
        host (:host cur)]
    (cond
      (some-> (:closed client) deref)
      {:ok? false :error {:code :ssrf/client-closed :message "client is closed"}}

      (<= remaining-budget 0)
      {:ok? false :error {:code :ssrf/budget-exhausted
                          :message (str "resolution budget exhausted (" (:budget-ms call-opts) "ms)")}}

      (<= remaining-hop 0)
      {:ok? false :error {:code :ssrf/timeout
                          :message (str "hop timeout exhausted (" (:hop-timeout-ms call-opts) "ms)")}}

      :else
      (let [hop-timeout (long (:hop-timeout-ms call-opts))
            hop-remaining (max 1 remaining-hop)
            timeout-ms (clamp-int-ms (min hop-timeout remaining-budget remaining-hop))
            blocked-info (atom nil)
            req (make-hop-request (:uri cur) method headers timeout-ms)
            ctx (HttpClientContext/create)
            handler (reify HttpClientResponseHandler
                      (handleResponse [_ resp]
                        (let [^ClassicHttpResponse r resp]
                          (handle-response ctx r call-opts method hop-deadline budget-deadline resolve-only?))))
            executor ^ExecutorService (:executor client)
            submitted (try
                        {:ok? true
                         :future (.submit executor
                                          ^Callable (fn []
                                                      (binding [*hop-resolution-cache* hop-cache
                                                                *hop-blocked-info* blocked-info]
                                                        (.execute ^CloseableHttpClient (:client client)
                                                                  ^ClassicHttpRequest req
                                                                  ^HttpContext ctx
                                                                  ^HttpClientResponseHandler handler))))}
                        (catch RejectedExecutionException _
                          {:ok? false :error {:code :ssrf/client-closed :message "client is closed"}})
                        (catch Throwable e
                          {:ok? false :error {:code :ssrf/connection-failed
                                              :message (str "request submission failed: "
                                                            (or (.getMessage e) (.getName (class e))))}}))]
        (if-not (:ok? submitted)
          {:ok? false :error (:error submitted)}
          (let [^Future fut (:future submitted)]
            (try
              (let [res (.get fut (long hop-remaining) TimeUnit/MILLISECONDS)]
                (cond
                  (:deadline-exceeded res)
                  (if (:budget-limited? res)
                    {:ok? false :error {:code :ssrf/budget-exhausted :message "request budget exhausted"}}
                    {:ok? false :error {:code :ssrf/timeout :message "hop timed out"}})

                  (:budget-exhausted res)
                  {:ok? false :error {:code :ssrf/budget-exhausted :message "request budget exhausted"}}

                  (:io-error res)
                  {:ok? false :error {:code :ssrf/connection-failed :message (:io-error res)}}

                  (:peer-blocked res)
                  {:ok? false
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
                (if (>= (long hop-deadline) (long budget-deadline))
                  {:ok? false :error {:code :ssrf/budget-exhausted
                                      :message (str "request exceeded budget (" (:budget-ms call-opts) "ms)")}}
                  {:ok? false :error {:code :ssrf/timeout
                                      :message (str "hop timed out after " hop-timeout "ms")}}))
              (catch InterruptedException _
                (try (.cancel ^HttpUriRequestBase req) (catch Exception _ nil))
                (.cancel ^Future fut true)
                (.interrupt (Thread/currentThread))
                {:ok? false :error {:code :ssrf/connection-failed :message "request interrupted"}})
              (catch ExecutionException e
                {:ok? false :error (classify-failure (or (.getCause e) e) host blocked-info
                                                     budget-deadline hop-deadline)})
              (catch Exception e
                {:ok? false :error (classify-failure e host blocked-info
                                                     budget-deadline hop-deadline)}))))))))

(defn- execute-hop-with-fallback
  "For `resolve-redirects`, a HEAD that receives 405/501 is retried with GET
  (destination resolution only, body discarded). Both attempts share one
  per-hop DNS cache, so the hop still performs a single DNS resolution."
  [client call-opts cur method headers budget-deadline resolve-only?]
  (let [hop-cache (atom {})
        now (System/currentTimeMillis)
        hop-timeout (long (:hop-timeout-ms call-opts))
        hop-deadline (min (long budget-deadline) (saturating-add now hop-timeout))
        r (execute-hop client call-opts cur method headers budget-deadline hop-deadline
                       resolve-only? hop-cache)]
    (if (and (:ok? r)
             resolve-only?
             (= "HEAD" method)
             (contains? #{405 501} (get-in r [:response :status])))
      (execute-hop client call-opts cur "GET" headers budget-deadline hop-deadline true hop-cache)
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

;; ---------------------------------------------------------------------------
;; Call validation and request engine
;; ---------------------------------------------------------------------------

(defn- validate-client [client]
  (cond
    (not (map? client))
    {:ok? false :code :ssrf/invalid-client
     :message "client must be created with qrsl.ssrf.core/make-client"}

    (some-> (:closed client) deref)
    {:ok? false :code :ssrf/client-closed :message "client is closed"}

    (not (instance? CloseableHttpClient (:client client)))
    {:ok? false :code :ssrf/invalid-client :message "invalid client"}

    (not (instance? ExecutorService (:executor client)))
    {:ok? false :code :ssrf/invalid-client :message "invalid client"}

    (not (map? (:opts client)))
    {:ok? false :code :ssrf/invalid-client :message "invalid client"}

    :else {:ok? true}))

(defn- validate-call-opts
  "Validate per-call options against the whitelist and return the single
  effective options map used for the rest of the request."
  [base-opts opts]
  (cond
    (not (map? opts))
    (invalid-option "options must be a map")

    :else
    (let [unknown (vec (remove allowed-call-options (keys opts)))]
      (if (seq unknown)
        (invalid-option (str "unsupported per-call option(s): " (pr-str unknown)))
        (let [candidate (merge base-opts (select-keys opts allowed-call-options))
              budget (check-positive-long :budget-ms (:budget-ms candidate))
              hop (check-positive-long :hop-timeout-ms (:hop-timeout-ms candidate))
              max-red (check-nonneg-long :max-redirects (:max-redirects candidate))
              max-bytes (check-nonneg-long :max-response-bytes (:max-response-bytes candidate))
              follow (check-boolean :follow-redirects? (:follow-redirects? candidate))
              headers (normalize-request-headers (:headers candidate))
              method (normalize-method (:method candidate))]
          (if-let [bad (some #(when-not (:ok? %) %) [budget hop max-red max-bytes follow headers method])]
            bad
            {:ok? true
             :call-opts (assoc candidate
                               :budget-ms (:value budget)
                               :hop-timeout-ms (:value hop)
                               :max-redirects (:value max-red)
                               :max-response-bytes (:value max-bytes)
                               :follow-redirects? (:value follow)
                               :headers (:headers headers)
                               :method (:value method))}))))))

(defn- boundary-error
  "Last-resort mapping of an escaped Throwable to the structured error shape."
  [^Throwable t]
  (let [d (ex-data t)
        interrupted? (instance? InterruptedException t)
        _ (when interrupted? (.interrupt (Thread/currentThread)))
        code (cond
               interrupted? :ssrf/connection-failed
               (instance? RejectedExecutionException t) :ssrf/client-closed
               (and (map? d) (:code d)) (:code d)
               (instance? ArithmeticException t) :ssrf/invalid-option
               :else :ssrf/internal-error)
        message (or (when (map? d) (:message d))
                    (.getMessage t)
                    (.getName (class t)))]
    (error-result code (str message) [] nil {})))

(defn- run-request*
  [client opts mode]
  (let [client-check (validate-client client)]
    (if-not (:ok? client-check)
      (error-result (:code client-check) (:message client-check) [] nil {})
      (let [base-opts (:opts client)
            checked (validate-call-opts base-opts (if (map? opts) opts {:url nil}))]
        (if-not (:ok? checked)
          (let [e (:error checked)]
            (error-result (:code e) (:message e) [] nil {}))
          (let [call-opts (:call-opts checked)
                parsed-res (url/parse-url (:url call-opts))]
            (if-not (:ok? parsed-res)
              (error-result (get-in parsed-res [:error :code])
                            (get-in parsed-res [:error :message])
                            []
                            nil
                            {})
              (let [start-ms (System/currentTimeMillis)
                    deadline (saturating-add start-ms (long (:budget-ms call-opts)))
                    max-redirects (long (:max-redirects call-opts))
                    follow? (if (= mode :resolve-redirects)
                              true
                              (boolean (:follow-redirects? call-opts)))
                    initial-headers (:headers call-opts)
                    initial-method (if (= mode :resolve-redirects)
                                     "HEAD"
                                     (:method call-opts))]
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

                      (<= (- (long deadline) (System/currentTimeMillis)) 0)
                      (error-result :ssrf/budget-exhausted
                                    (str "resolution budget exhausted (" (:budget-ms call-opts) "ms)")
                                    hops href {})

                      :else
                      (let [gate (check-literal-host call-opts (:host cur) (:ip cur))]
                        (if-not (:ok? gate)
                          (let [e (:error gate)]
                            {:ok? false
                             :error (merge e {:hop hop-no :url href :host (:host cur)})
                             :hops (conj done-hops {:url href :status nil :method method :blocked true})
                             :final-url href})
                          (let [attempt (execute-hop-with-fallback client call-opts cur method headers
                                                                   deadline (= mode :resolve-redirects))]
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
                                        (if (and (= href next-href)
                                                 (not= (:fragment cur) (:fragment next-url)))
                                          (merge result-base result-body)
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
                                                  method' (if (= mode :resolve-redirects)
                                                            "HEAD"
                                                            (next-method status (:method resp)))]
                                              (recur next-url
                                                     hops'
                                                     (inc redirects)
                                                     headers'
                                                     method'
                                                     (conj visited href)))))))))))))))))))))))))

(defn- run-request
  "Boundary-guarded request engine. Never throws for network, DNS,
  validation, option, closed-client or timeout failures."
  [client opts mode]
  (try
    (run-request* client opts mode)
    (catch Throwable t
      (boundary-error t))))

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
    :method               :get (default) or :head (\"GET\" / \"HEAD\" accepted)
    :headers              map of header names (string/keyword) to string values
    :max-redirects        override client default
    :budget-ms            override client default
    :max-response-bytes   override client default
    :hop-timeout-ms       override client default (absolute per-hop deadline)
    :follow-redirects?    default true

  Instance-level options such as `:resolver`, `:allow-loopback?` and
  `:allow-addresses` are not accepted per call and return
  `:ssrf/invalid-option`.

  Returns on success:
    {:ok? true :status 200 :final-url \"…\" :hops [...] :headers {...}
     :body \"…\" :truncated? false}

  Returns on failure:
    {:ok? false
     :error {:code :ssrf/blocked-ip :message \"…\" :hop 1 :url \"…\"}
     :hops [...] :final-url \"…\"}

  Never throws: invalid options/headers/method, calls after `close!`, network,
  DNS, validation and timeout failures all return structured error maps."
  ([client opts-or-url] (run-request client (coerce-opts opts-or-url) :request))
  ([client url opts] (run-request client (assoc (coerce-opts opts) :url url) :request)))

(defn resolve-redirects
  "Resolve a URL to its final destination without downloading bodies.

  Uses HEAD for every hop and retries with GET (body discarded) when a hop
  answers 405/501, matching the QRSL resolver contract. Returns the same
  structured shape as `request` (without `:body`). Never throws."
  ([client opts-or-url] (run-request client (coerce-opts opts-or-url) :resolve-redirects))
  ([client url opts] (run-request client (assoc (coerce-opts opts) :url url) :resolve-redirects)))
