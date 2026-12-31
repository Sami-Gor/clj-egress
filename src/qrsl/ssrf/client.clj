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
  (:import (java.io ByteArrayOutputStream IOException InputStream)
           (java.net IDN InetAddress InetSocketAddress Socket SocketTimeoutException
                     UnknownHostException URI)
           (java.nio.charset StandardCharsets)
           (java.util Locale)
           (java.util.concurrent Callable ExecutionException Executor
                                 ExecutorService Future FutureTask
                                 LinkedBlockingQueue RejectedExecutionException
                                 ThreadFactory ThreadPoolExecutor TimeUnit
                                 TimeoutException)
           (java.util.concurrent.atomic AtomicInteger)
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
                                    HttpConnection HttpEntity Header HttpMessage)
           (org.apache.hc.core5.http.config Http1Config)
           (org.apache.hc.core5.http.io EofSensorInputStream
                                        HttpConnectionFactory
                                        HttpClientResponseHandler SocketConfig)
           (org.apache.hc.core5.http.io.entity ByteArrayEntity)
           (org.apache.hc.core5.http.protocol HttpContext)
           (org.apache.hc.core5.util Timeout)))

;; ---------------------------------------------------------------------------
;; Defaults and small helpers
;; ---------------------------------------------------------------------------

(def defaults
  {:max-redirects 5
   :budget-ms 5000
   :hop-timeout-ms 2000
   :body-timeout-ms nil
   :min-body-bytes-per-sec nil
   :as :string
   :content-types nil
   :idn? false
   :max-response-bytes 65536
   :max-request-bytes 1048576
   :max-connections 16
   :executor nil
   :user-agent "qrsl-ssrf/0.1"
   :allow-loopback? false
   :allow-public-transition? false
   :follow-redirects? true
   :headers {}
   :allowed-hosts nil
   :blocked-hosts nil
   :allowed-cidrs nil
   :blocked-cidrs nil
   :allowed-methods #{:get :head}})

(def ^:private redirect-statuses #{301 302 303 307 308})

(def ^:private supported-methods #{:get :head :post})
(def ^:private body-methods #{"POST"})

;; Conservative HTTP/1.1 response limits enforced by HttpClient's Http1Config.
(def ^:private http1-max-header-count 200)
(def ^:private http1-max-line-length 8192)

(def ^:private allowed-call-options
  "Keys a caller may override per request. Instance-level security options
  (`:allow-loopback?`, `:allow-addresses`, `:resolver`, ...) are intentionally
  not per-call overridable."
  #{:url :method :headers :max-redirects :budget-ms :max-response-bytes
    :max-request-bytes :body :hop-timeout-ms :body-timeout-ms
    :min-body-bytes-per-sec :as :content-types :idn? :allow-idn?
    :follow-redirects?})

(def ^:private forbidden-request-headers
  "Headers the caller may not override: framing, routing and compression
  negotiation are owned by the client."
  #{"host" "content-length" "connection" "transfer-encoding" "upgrade"
    "proxy-connection" "te" "trailer" "accept-encoding" "expect"})

(def ^:private header-name-re
  "RFC 9110 token for header field names (no whitespace allowed)."
  #"^[!#$%&'*+\-.^_|~0-9A-Za-z]+$")

(def ^:private url-scheme-re
  #"^([A-Za-z][A-Za-z0-9+.\-]*):(.*)$")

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

(declare normalize-idn-host)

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

(defn- check-optional-positive-long [k v]
  (if (nil? v)
    {:ok? true :value nil}
    (check-positive-long k v)))

(defn- check-optional-positive-number [k v]
  (if (nil? v)
    {:ok? true :value nil}
    (let [d (when (number? v) (double v))]
      (if (and d (not (Double/isNaN d)) (not (Double/isInfinite d)) (pos? d))
        {:ok? true :value v}
        (invalid-option (str k " must be a positive number or nil"))))))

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

(defn- check-allowed-methods [v]
  (if-not (and (coll? v) (not (map? v)))
    (invalid-option ":allowed-methods must be a non-empty collection of supported methods (:get, :head, :post)")
    (let [items (vec v)]
      (cond
        (empty? items)
        (invalid-option ":allowed-methods must not be empty")

        (some #(not (contains? supported-methods %)) items)
        (invalid-option (str ":allowed-methods contains unsupported method(s): "
                             (pr-str (remove #(contains? supported-methods %) items))
                             " (supported: :get, :head, :post)"))

        :else
        {:ok? true :value (set items)}))))

(defn- check-idn-option
  "Validate :idn? (or its :allow-idn? alias) against `base`; both must be
  booleans when supplied and must agree if both are present."
  [opts base]
  (let [has-idn (contains? opts :idn?)
        has-alias (contains? opts :allow-idn?)]
    (cond
      (and has-idn has-alias (not= (:idn? opts) (:allow-idn? opts)))
      (invalid-option ":idn? and :allow-idn? must match when both are supplied")

      has-idn
      (check-boolean :idn? (:idn? opts))

      has-alias
      (check-boolean :allow-idn? (:allow-idn? opts))

      :else
      (check-boolean :idn? base))))

(defn- check-string [k v]
  (if (string? v)
    {:ok? true :value v}
    (invalid-option (str k " must be a string"))))

(defn- normalize-media-type
  "Normalize a media type / Content-Type header value for comparison:
  lower-case the media type and drop parameters after `;`. Returns nil when
  no non-blank media type remains."
  [v]
  (when (string? v)
    (let [base (-> v str/trim (str/split #";" 2) first str/trim)]
      (when-not (str/blank? base)
        (lower-case base)))))

(defn- check-as [v]
  (if (contains? #{:string :bytes} v)
    {:ok? true :value v}
    (invalid-option ":as must be :string or :bytes")))

(defn- check-content-types [v]
  (if (nil? v)
    {:ok? true :value nil}
    (let [items (when (and (coll? v) (not (map? v))) (vec v))]
      (if (or (nil? items)
              (empty? items)
              (some (fn [x] (or (not (string? x))
                                (nil? (normalize-media-type x))))
                    items))
        (invalid-option ":content-types must be a non-empty collection of non-blank strings or nil")
        {:ok? true :value (set (map normalize-media-type items))}))))

(defn- normalize-request-body
  "Validate and snapshot a per-call request body. Only strings (encoded as
  UTF-8) and byte arrays (copied) are supported; streams and other types fail
  closed with :ssrf/invalid-option. Enforces `max-bytes` on the encoded byte
  length and returns {:ok? true :value byte[]|nil} or a structured error map."
  [raw max-bytes]
  (cond
    (nil? raw)
    {:ok? true :value nil}

    (string? raw)
    (let [b (.getBytes ^String raw StandardCharsets/UTF_8)
          size (alength ^bytes b)]
      (if (> size (long max-bytes))
        {:ok? false
         :error {:code :ssrf/request-body-too-large
                 :message (str "request body exceeds :max-request-bytes ("
                               size " > " max-bytes " bytes)")
                 :limit max-bytes
                 :size size}}
        {:ok? true :value b}))

    (bytes? raw)
    (let [size (alength ^bytes raw)]
      (if (> size (long max-bytes))
        {:ok? false
         :error {:code :ssrf/request-body-too-large
                 :message (str "request body exceeds :max-request-bytes ("
                               size " > " max-bytes " bytes)")
                 :limit max-bytes
                 :size size}}
        {:ok? true :value (aclone ^bytes raw)}))

    :else
    (invalid-option "request :body must be a string or byte[] (streams are not supported)")))

(def ^:private policy-option-aliases
  {:allowed-hosts [:allowed-hosts :allow-hosts :allowed-hostnames :host-allowlist]
   :blocked-hosts [:blocked-hosts :block-hosts :deny-hosts
                   :blocked-hostnames :host-blocklist]
   :allowed-cidrs [:allowed-cidrs :allow-cidrs :allowed-networks
                   :allowed-ips :ip-allowlist :cidr-allowlist]
   :blocked-cidrs [:blocked-cidrs :block-cidrs :deny-cidrs
                   :blocked-networks :blocked-ips :ip-blocklist
                   :cidr-blocklist]})

(defn- resolve-policy-option
  "Resolve one custom policy option from `user-opts`, accepting a canonical
  name or any alias, rejecting ambiguous multiple aliases."
  [user-opts k]
  (let [present (filterv #(contains? user-opts %) (get policy-option-aliases k))]
    (cond
      (empty? present)
      {:ok? true :value nil}

      (> (count present) 1)
      (invalid-option (str "multiple aliases supplied for " k ": " (pr-str present)))

      :else
      {:ok? true :value (get user-opts (first present))})))

(defn- check-policy-collection [k v]
  (cond
    (nil? v)
    {:ok? true :value []}

    (not (and (coll? v) (not (map? v))))
    (invalid-option (str k " must be a collection of strings or nil"))

    :else
    (let [items (vec v)]
      (if (some #(or (not (string? %)) (str/blank? %)) items)
        (invalid-option (str k " must contain only non-blank strings"))
        {:ok? true :value items}))))

(defn- normalize-host-policy-entry [raw]
  (let [idn (normalize-idn-host raw)]
    (if-not (:ok? idn)
      (invalid-option (str "invalid host policy entry " (pr-str raw)
                           ": " (:message (:error idn))))
      (let [parsed (url/parse-url (str "http://" (:value idn) "/"))]
        (if (:ok? parsed)
          {:ok? true :value (get-in parsed [:url :host])}
          (invalid-option (str "invalid host policy entry " (pr-str raw))))))))

(defn- check-host-policy [k v]
  (let [coll (check-policy-collection k v)]
    (if-not (:ok? coll)
      coll
      (let [checks (mapv normalize-host-policy-entry (:value coll))]
        (if-let [bad (some #(when-not (:ok? %) %) checks)]
          bad
          {:ok? true :value (set (map :value checks))})))))

(defn- check-cidr-policy [k v]
  (let [coll (check-policy-collection k v)]
    (if-not (:ok? coll)
      coll
      (let [checks (mapv (fn [s]
                           (if-let [c (ip/parse-cidr s)]
                             {:ok? true :value c}
                             (invalid-option (str "invalid CIDR policy entry "
                                                  (pr-str s)))))
                         (:value coll))]
        (if-let [bad (some #(when-not (:ok? %) %) checks)]
          bad
          {:ok? true :value (vec (map :value checks))})))))

(defn- check-int-range [k v lo hi]
  (if (and (integer? v) (<= lo v hi))
    {:ok? true :value (int v)}
    (invalid-option (str k " must be an integer between " lo " and " hi))))

(defn- check-executor [v]
  (if (or (nil? v) (instance? Executor v))
    {:ok? true :value v}
    (invalid-option ":executor must implement java.util.concurrent.Executor or be nil")))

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
  "True when `addr` is blocked under `opts`. Custom `:blocked-cidrs` always win;
  a non-empty `:allowed-cidrs` restricts allowed addresses and explicitly permits
  matching ranges that would otherwise be blocked. `:allow-addresses` is a
  test-only set of InetAddress values that bypasses the default blocklist for a
  specific literal."
  [^InetAddress addr opts]
  (let [b (.getAddress addr)
        allow (:allow-addresses opts)
        blocked-cidrs (:blocked-cidrs opts)
        allowed-cidrs (:allowed-cidrs opts)]
    (cond
      (some #(ip/cidr-matches-bytes? % b) blocked-cidrs)
      true

      (and allow (some (fn [^InetAddress a]
                         (= (seq (.getAddress a)) (seq b)))
                       allow))
      false

      :else
      (let [default-blocked? (ip/blocked-address-bytes? b opts)]
        (if (seq allowed-cidrs)
          (not (some #(ip/cidr-matches-bytes? % b) allowed-cidrs))
          default-blocked?)))))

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

(defn- ascii-dns-host
  "HC5's Host type converts punycode A-labels to Unicode for display before
  calling the DnsResolver. Convert any non-ASCII host back to its ASCII
  A-label so resolver calls, cache keys and blocked-address matching use the
  normalized ASCII host."
  [host]
  (let [raw-host (str host)]
    (if (some #(> (int %) 127) raw-host)
      (let [r (normalize-idn-host raw-host false)]
        (if (:ok? r)
          {:ok? true :value (:value r)}
          r))
      {:ok? true :value raw-host})))

(defn- pinning-dns-resolver
  "A DnsResolver that resolves and validates every address at connect time.
  Any blocked or empty answer throws UnknownHostException before a socket is
  opened. A blocked address is recorded in *hop-blocked-info* so the caller
  can surface a precise `:ssrf/blocked-ip` error for this hop only."
  [resolver opts]
  (reify DnsResolver
    (resolve [_ host]
      (let [host-res (ascii-dns-host host)]
        (if-not (:ok? host-res)
          (throw (UnknownHostException. (str "IDN normalization failed for " host)))
          (let [host (:value host-res)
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
                (into-array InetAddress (:addresses res))))))))
    (resolveCanonicalHostname [_ host]
      (let [r (ascii-dns-host host)]
        (if (:ok? r) (:value r) (str host))))))

(defn- no-connection-reuse
  "ConnectionReuseStrategy that never reuses a connection. Each hop opens a
  fresh connection, which means every hop goes through the pinning DnsResolver
  exactly once and never inherits a previously validated socket."
  []
  (reify ConnectionReuseStrategy
    (keepAlive [_ _request _response _context] false)))

(defn- peer-validating-connection-factory
  "Wrap an HttpConnectionFactory so createConnection(Socket) validates the
  connected socket's peer address before HC5 creates the managed connection.
  This runs before any request bytes (including request bodies) are written;
  the response-handler peer check remains as a second layer."
  ^HttpConnectionFactory [^HttpConnectionFactory delegate opts]
  (reify HttpConnectionFactory
    (^HttpConnection createConnection [_ ^Socket socket]
      (when-let [^InetAddress addr (when socket (.getInetAddress socket))]
        (when (address-blocked? addr opts)
          (throw (IOException.
                  (str "blocked non-public destination "
                       (.getHostAddress addr))))))
      (cast HttpConnection (.createConnection delegate socket)))))

(defn- daemon-thread-factory
  "ThreadFactory creating numbered daemon threads for the fallback pool."
  []
  (let [counter (AtomicInteger. 1)]
    (reify ThreadFactory
      (newThread [_ r]
        (let [^Thread t (Thread. ^Runnable r)]
          (.setName t (str "clj-egress-worker-" (.getAndIncrement counter)))
          (.setDaemon t true)
          t)))))

(defn- new-fallback-executor
  "Bounded daemon-thread pool used when virtual threads are unavailable."
  (^ExecutorService [] (new-fallback-executor 16))
  (^ExecutorService [max-connections]
   (let [pool-size (max 1 (min (long max-connections) 64))
         ^LinkedBlockingQueue queue (LinkedBlockingQueue. (int 1024))
         ^ThreadFactory tf (daemon-thread-factory)]
     (ThreadPoolExecutor. (int pool-size) (int pool-size)
                          0 TimeUnit/MILLISECONDS
                          queue tf))))

(defn- new-default-executor
  "Prefer per-task virtual threads when the runtime provides
  Executors/newVirtualThreadPerTaskExecutor (JDK 21+), invoked reflectively so
  this namespace also loads on JDK 17. Otherwise use the bounded fallback."
  (^ExecutorService [] (new-default-executor 16))
  (^ExecutorService [max-connections]
   (try
     (let [^Class executors-class (Class/forName "java.util.concurrent.Executors")
           ^java.lang.reflect.Method m (.getMethod executors-class
                                                 "newVirtualThreadPerTaskExecutor"
                                                 (into-array Class []))
           result (.invoke m nil (object-array 0))]
       (cast ExecutorService result))
     (catch Throwable _
       (new-fallback-executor max-connections)))))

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
    :body-timeout-ms           nil    max time to read a response body after
                               headers arrive (nil disables)
    :min-body-bytes-per-sec    nil    minimum average body throughput floor
                               checked after a 500 ms grace period (nil disables)
    :as                        :string response body representation: :string
                               (UTF-8 decoded) or :bytes (byte[])
    :content-types             nil    optional collection of allowed response
                               media types (case-insensitive, parameters ignored)
    :idn?                      false  enable UTS #46/IDN punycode host
                               normalization (alias :allow-idn?)
    :allowed-methods           #{:get :head}
                               instance-level method allowlist. Supported
                               methods are :get, :head and :post; :post must be
                               explicitly enabled before POST requests or
                               per-call :body values are accepted.
    :max-request-bytes         1048576  hard cap for materialized request
                               bodies (strings or byte[] only); request-body
                               values are snapshotted before any network I/O
    :allowed-hosts             nil    optional collection of allowed hostname
                               patterns (exact or `.suffix` subdomain matches)
    :blocked-hosts             nil    optional collection of blocked hostname
                               patterns (takes precedence over allowed hosts)
    :allowed-cidrs             nil    optional collection of allowed IPv4/IPv6
                               literals or CIDRs (non-empty list restricts and
                               explicitly permits matching addresses)
    :blocked-cidrs             nil    optional collection of blocked IPv4/IPv6
                               literals or CIDRs (always takes precedence)
    :max-response-bytes        65536  body cap; larger bodies are truncated
    :max-connections           16
    :executor                  nil    optional java.util.concurrent.Executor;
                               nil creates a virtual-thread executor on JDK 21+
                               or a bounded daemon pool on JDK 17+. Caller-owned
                               executors are never shut down by close!.
    :user-agent                \"qrsl-ssrf/0.1\"  fallback when no explicit
                               User-Agent :headers entry is supplied
    :headers                   {}  default request headers; per-call :headers
                               merge over these case-insensitively (per-call
                               wins; duplicate names within one map rejected)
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
   (let [user-opts (or opts {})
         _ (when (contains? user-opts :body)
             (throw (ex-info ":body is only accepted per request, not on make-client"
                             {:type ::invalid-option :code :ssrf/invalid-option})))
         merged (merge defaults user-opts)
         budget (require-ok (check-positive-long :budget-ms (:budget-ms merged)))
         hop-timeout (require-ok (check-positive-long :hop-timeout-ms (:hop-timeout-ms merged)))
         body-timeout (require-ok (check-optional-positive-long :body-timeout-ms (:body-timeout-ms merged)))
         min-body-rate (require-ok (check-optional-positive-number :min-body-bytes-per-sec
                                                                  (:min-body-bytes-per-sec merged)))
         as (require-ok (check-as (:as merged)))
         content-types (require-ok (check-content-types (:content-types merged)))
         idn (require-ok (check-idn-option user-opts false))
         allowed-methods (require-ok (check-allowed-methods (:allowed-methods merged)))
         max-request-bytes (require-ok (check-positive-long :max-request-bytes
                                                           (:max-request-bytes merged)))
         allowed-hosts (require-ok
                        (check-host-policy :allowed-hosts
                                           (require-ok (resolve-policy-option user-opts :allowed-hosts))))
         blocked-hosts (require-ok
                        (check-host-policy :blocked-hosts
                                           (require-ok (resolve-policy-option user-opts :blocked-hosts))))
         allowed-cidrs (require-ok
                        (check-cidr-policy :allowed-cidrs
                                           (require-ok (resolve-policy-option user-opts :allowed-cidrs))))
         blocked-cidrs (require-ok
                        (check-cidr-policy :blocked-cidrs
                                           (require-ok (resolve-policy-option user-opts :blocked-cidrs))))
         max-redirects (require-ok (check-nonneg-long :max-redirects (:max-redirects merged)))
         max-response-bytes (require-ok (check-nonneg-long :max-response-bytes (:max-response-bytes merged)))
         max-connections (require-ok (check-int-range :max-connections (:max-connections merged)
                                                      1 Integer/MAX_VALUE))
         user-agent (require-ok (check-string :user-agent (:user-agent merged)))
         follow-redirects? (require-ok (check-boolean :follow-redirects? (:follow-redirects? merged)))
         allow-loopback? (require-ok (check-boolean :allow-loopback? (:allow-loopback? merged)))
         allow-public-transition? (require-ok (check-boolean :allow-public-transition? (:allow-public-transition? merged)))
         resolver (require-ok (check-resolver (:resolver merged)))
         executor-opt (require-ok (check-executor (:executor merged)))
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
                     :body-timeout-ms body-timeout
                     :min-body-bytes-per-sec min-body-rate
                     :as as
                     :content-types content-types
                     :idn? idn
                     :allowed-methods allowed-methods
                     :max-request-bytes max-request-bytes
                     :allowed-hosts allowed-hosts
                     :blocked-hosts blocked-hosts
                     :allowed-cidrs allowed-cidrs
                     :blocked-cidrs blocked-cidrs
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
         base-conn-factory (-> (ManagedHttpClientConnectionFactory/builder)
                               (.http1Config http1-config)
                               (.build))
         conn-factory (peer-validating-connection-factory base-conn-factory opts)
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
         executor (or executor-opt (new-default-executor max-connections))]
     {:client http-client
      :conn-manager conn-manager
      :executor executor
      :owns-executor? (nil? executor-opt)
      :opts opts
      :resolver resolver
      :closed (atom false)})))

(defn close!
  "Close the HTTP client. Shuts down the executor only when clj-egress created
  it; caller-supplied :executor instances are left running. Idempotent; returns
  true."
  [client]
  (when-let [closed (:closed client)]
    (reset! closed true))
  (when (and (:owns-executor? client)
             (instance? ExecutorService (:executor client)))
    (try
      (.shutdownNow ^ExecutorService (:executor client))
      (catch Exception _ nil)))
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

(defn- has-control-chars?
  "True when `s` contains an ASCII control character (0x00-0x1F or 0x7F)."
  [^String s]
  (some (fn [c]
          (let [n (int c)]
            (or (<= 0 n 0x1f) (= n 0x7f))))
        s))

(defn- normalize-request-headers
  "Validate and normalize one caller-supplied header map.

  Returns `{:ok? true :headers {lowercase-name string-value}}` or
  `{:ok? false :error {:code :ssrf/invalid-header …}}`. Header names must be
  RFC 9110 tokens (no leading/trailing whitespace); values must be strings
  without ASCII control characters. Names are compared case-insensitively, and
  two names that differ only in case within this same map are rejected.
  Caller-supplied framing/routing headers managed by the client (for example
  Host, Connection, Content-Length, Transfer-Encoding, TE and Expect) are
  rejected with `:ssrf/invalid-header` before any request reaches HttpClient."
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
                                  (not (re-matches header-name-re n))
                                  (and (string? v) (has-control-chars? v)))
                          [k v])))
                    entries)]
      (if bad
        (opt-error :ssrf/invalid-header
                   (str "invalid header name or value: " (pr-str (first bad))))
        (let [normalized (mapv (fn [[k v]] [(lower-case (header-name k)) v]) entries)
              duplicate-names (->> normalized
                                   (group-by first)
                                   (keep (fn [[n vs]] (when (> (count vs) 1) n)))
                                   sort)]
          (if (seq duplicate-names)
            (opt-error :ssrf/invalid-header
                       (str "duplicate header name(s) (case-insensitive): "
                            (str/join ", " duplicate-names)))
            (if-let [forbidden (some (fn [[k _]]
                                       (when (contains? forbidden-request-headers k) k))
                                     normalized)]
              (opt-error :ssrf/invalid-header
                         (str "forbidden request header " (pr-str forbidden)
                              ": managed by clj-egress and may not be set by callers"))
              {:ok? true :headers (into {} normalized)})))))))

(defn- normalize-method
  "Allowlist the HTTP method against supported methods (:get, :head, :post)
  and the client's instance-level :allowed-methods set. Accepts keywords or
  strings. Returns {:ok? true :value \"GET\"|\"HEAD\"|\"POST\"} or an
  :ssrf/invalid-method error."
  [allowed-methods m]
  (let [s (cond
            (nil? m) "GET"
            (and (keyword? m) (nil? (namespace m))) (name m)
            (string? m) m
            :else nil)]
    (if (nil? s)
      (opt-error :ssrf/invalid-method "method must be :get, :head, or :post")
      (let [u (upper-case s)
            kw (case u
                 "GET" :get
                 "HEAD" :head
                 "POST" :post
                 nil)]
        (cond
          (nil? kw)
          (opt-error :ssrf/invalid-method (str "unsupported method: " (pr-str m)))

          (not (contains? allowed-methods kw))
          (opt-error :ssrf/invalid-method
                     (str "method " u " is not enabled; add " kw
                          " to :allowed-methods"))

          :else
          {:ok? true :value u})))))

(defn- has-non-ascii? [s]
  (some #(> (int %) 127) s))

(defn- split-authority-tail
  "Split authority + path/query/fragment at the first `/`, `?` or `#`."
  [^String s]
  (loop [i 0]
    (if (or (>= i (.length s))
            (let [c (.charAt s i)]
              (or (= c \/) (= c \?) (= c \#))))
      [(subs s 0 i) (subs s i)]
      (recur (inc i)))))

(def ^:private allowed-idn-char-types
  "Unicode character categories allowed in raw IDN host labels: letters,
  numbers and combining marks. Punctuation, separators, symbols, controls and
  whitespace (including fullwidth/ideographic dots) are rejected rather than
  silently mapped."
  #{Character/UPPERCASE_LETTER Character/LOWERCASE_LETTER
    Character/TITLECASE_LETTER Character/MODIFIER_LETTER
    Character/OTHER_LETTER Character/DECIMAL_DIGIT_NUMBER
    Character/LETTER_NUMBER Character/OTHER_NUMBER
    Character/NON_SPACING_MARK Character/COMBINING_SPACING_MARK
    Character/ENCLOSING_MARK})

(defn- idn-disallowed-char?
  "True when `host` contains a non-ASCII character outside letters, numbers
  and combining marks (for example U+3002, U+FF0E or U+FF61 dot separators)."
  [^String host]
  (some (fn [c]
          (let [cp (int c)]
            (when (> cp 127)
              (not (contains? allowed-idn-char-types
                              (Character/getType cp))))))
        host))

(defn- idn-raw-label-invalid?
  "True when a raw (pre-IDN) label is empty, starts/ends with `-`, or has
  `--` at indices 2-3 without being an `xn--` A-label."
  [^String label]
  (or (empty? label)
      (str/starts-with? label "-")
      (str/ends-with? label "-")
      (and (>= (count label) 4)
           (= "--" (subs label 2 4))
           (not (str/starts-with? (lower-case label) "xn--")))))

(defn- idn-raw-host-invalid? [^String host]
  (some idn-raw-label-invalid? (str/split host #"\." -1)))

(defn- normalize-idn-host
  "Convert a Unicode hostname to ASCII A-labels with Java's IDN processing
  (STD3 rules enabled, unassigned code points disallowed). With `strict?`
  true, reject non-ASCII punctuation/separator characters and invalid raw
  labels (empty labels, leading/trailing hyphens, non-`xn--` `--`) before IDN
  mapping so they cannot be silently normalized. Returns
  {:ok? true :value ascii-host} or {:ok? false :error {...}}."
  ([host] (normalize-idn-host host true))
  ([^String host strict?]
   (cond
     (and strict?
          (or (idn-disallowed-char? host)
              (idn-raw-host-invalid? host)))
     {:ok? false
      :error {:code :ssrf/invalid-host
              :message "invalid internationalized hostname: disallowed separator, hyphen, or punctuation character"}}

     :else
     (try
       (let [ascii (IDN/toASCII host IDN/USE_STD3_ASCII_RULES)]
         (if (and (string? ascii)
                  (seq ascii)
                  (not (has-non-ascii? ascii)))
           {:ok? true :value (lower-case ascii)}
           {:ok? false
            :error {:code :ssrf/invalid-host
                    :message "invalid internationalized hostname"}}))
       (catch Exception e
         {:ok? false
          :error {:code :ssrf/invalid-host
                  :message (str "invalid internationalized hostname: "
                                (or (.getMessage e) "IDN conversion failed"))}})))))

(defn- normalize-idn-url
  "When IDN is enabled, convert a non-ASCII hostname in an absolute URL or
  scheme-relative redirect reference to ASCII punycode before strict URL
  parsing. ASCII inputs and references without a host are returned unchanged
  so the existing parser still performs all validation."
  [raw]
  (if-not (and (string? raw) (has-non-ascii? raw))
    {:ok? true :value raw}
    (let [absolute (when-let [[_ scheme after] (re-matches url-scheme-re raw)]
                     (when (str/starts-with? after "//")
                       {:prefix (str scheme "://")
                        :rest (subs after 2)}))
          scheme-relative (when (str/starts-with? raw "//")
                            {:prefix "//"
                             :rest (subs raw 2)})
          target (or absolute scheme-relative)]
      (if-not target
        {:ok? true :value raw}
        (let [[authority tail] (split-authority-tail (:rest target))]
          (if (or (str/includes? authority "@")
                  (str/starts-with? authority "[")
                  (> (count (filter #(= % \:) authority)) 1))
            {:ok? true :value raw}
            (let [i (str/index-of authority ":")
                  host (if i (subs authority 0 i) authority)
                  suffix (if i (subs authority i) "")]
              (if-not (has-non-ascii? host)
                {:ok? true :value raw}
                (let [r (normalize-idn-host host)]
                  (if-not (:ok? r)
                    r
                    {:ok? true
                     :value (str (:prefix target) (:value r) suffix tail)}))))))))))

(defn- host-pattern-match? [host pattern]
  (or (= host pattern)
      (and (not (str/includes? pattern ":"))
           (str/ends-with? host (str "." pattern)))))

(defn- host-policy-gate
  "Custom host policy check. `:blocked-hosts` wins; a non-empty
  `:allowed-hosts` restricts hosts to exact or subdomain suffix matches."
  [host opts]
  (let [allowed (:allowed-hosts opts)
        blocked (:blocked-hosts opts)]
    (cond
      (some #(host-pattern-match? host %) blocked)
      {:ok? false
       :error {:code :ssrf/blocked-host
               :message (str "host " host " is blocked by policy")}}

      (and (seq allowed) (not (some #(host-pattern-match? host %) allowed)))
      {:ok? false
       :error {:code :ssrf/blocked-host
               :message (str "host " host " is not allowed by policy")}}

      :else
      {:ok? true})))

(defn- resolve-location-with-idn [cur location idn?]
  (if-not idn?
    (url/resolve-location cur location)
    (if (and (string? location) (> (count location) url/max-location-length))
      ;; Let the strict resolver reject over-long Location values without
      ;; running IDN regex normalization first.
      (url/resolve-location cur location)
      (let [prep (normalize-idn-url location)]
        (if (:ok? prep)
          (url/resolve-location cur (:value prep))
          prep)))))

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

(defn- make-hop-request ^HttpUriRequestBase [^URI uri method headers timeout-ms ^bytes body-bytes]
  (let [req (HttpUriRequestBase. method uri)]
    (build-request req headers)
    (when (and (contains? body-methods method) (some? body-bytes))
      (.setEntity ^HttpUriRequestBase req
                  (ByteArrayEntity. body-bytes
                                    (cast org.apache.hc.core5.http.ContentType nil))))
    (.setConfig req (-> (RequestConfig/custom)
                        (.setRedirectsEnabled false)
                        (.setContentCompressionEnabled false)
                        (.setHardCancellationEnabled true)
                        (.setConnectionRequestTimeout (Timeout/ofMilliseconds (long timeout-ms)))
                        (.setConnectTimeout (Timeout/ofMilliseconds (long timeout-ms)))
                        (.setResponseTimeout (Timeout/ofMilliseconds (long timeout-ms)))
                        (.build)))
    req))

(def ^:private body-throughput-grace-ms 500)

(defn- millis->nanos
  "Convert a non-negative millisecond count to nanoseconds, clamping at
  Long/MAX_VALUE."
  [ms]
  (let [n (* (bigint ms) 1000000)]
    (if (> n Long/MAX_VALUE)
      Long/MAX_VALUE
      (long n))))

(defn- elapsed-millis [start-ns now-ns]
  (max 0 (quot (- (long now-ns) (long start-ns)) 1000000)))

(defn- abort-body-read!
  "Abort the response stream/entity early so the underlying exchange disconnects
  and its connection cannot be reused or leaked back to the pool. HC5's
  ContentLengthInputStream.close() drains the remaining body, so prefer
  EofSensorInputStream.abort(), which aborts the endpoint without reading."
  [^InputStream in ^HttpEntity entity]
  (if (instance? EofSensorInputStream in)
    (try (.abort ^EofSensorInputStream in) (catch Exception _ nil))
    (do
      (try (when in (.close in)) (catch Exception _ nil))
      (try (when entity (.close entity)) (catch Exception _ nil)))))

(defn- abort-entity!
  "Abort a response entity before any body read without draining it."
  [^HttpEntity entity]
  (when entity
    (let [in (try (.getContent entity) (catch Exception _ nil))]
      (abort-body-read! in entity))))

(defn- read-bounded
  "Read at most `max-bytes` from the entity. Enforces the existing hop/budget
  deadline (`deadline-ms`), optional `body-timeout-ms` measured with nanoTime
  from the start of the body read, and optional `min-bytes-per-sec` average
  throughput floor after a grace period. Returns
  {:ok? true :bytes ... :truncated? bool},
  {:ok? false :error :deadline},
  {:ok? false :error :body-timeout :elapsed-ms ...},
  {:ok? false :error :throughput :bytes ... :elapsed-ms ... :min-bytes-per-sec ...},
  or {:ok? false :error :io :message ...}."
  [^HttpEntity entity max-bytes deadline-ms body-timeout-ms min-bytes-per-sec]
  (let [limit (max 0 (long max-bytes))]
    (if (nil? entity)
      {:ok? true :bytes (byte-array 0) :truncated? false}
      (try
        (let [in (.getContent entity)
              out (ByteArrayOutputStream.)
              buf (byte-array 8192)]
          (if (nil? in)
            {:ok? true :bytes (byte-array 0) :truncated? false}
            (let [start-ns (System/nanoTime)
                  body-deadline-ns (when body-timeout-ms
                                     (saturating-add start-ns
                                                     (millis->nanos (long body-timeout-ms))))
                  floor (when min-bytes-per-sec (double min-bytes-per-sec))
                  res
                  (loop [total 0]
                    (let [now-ns (System/nanoTime)
                          elapsed-ms (elapsed-millis start-ns now-ns)
                          effective-ms (max 1 elapsed-ms)
                          slow-throughput? (and floor
                                                (>= elapsed-ms body-throughput-grace-ms)
                                                (< (double total)
                                                   (* (double floor)
                                                      (/ (double effective-ms) 1000.0))))]
                      (cond
                        (>= (System/currentTimeMillis) (long deadline-ms))
                        {:ok? false :error :deadline}

                        (and body-deadline-ns (>= (long now-ns) (long body-deadline-ns)))
                        (do
                          (abort-body-read! in entity)
                          {:ok? false
                           :error :body-timeout
                           :elapsed-ms elapsed-ms})

                        slow-throughput?
                        (do
                          (abort-body-read! in entity)
                          {:ok? false
                           :error :throughput
                           :bytes total
                           :elapsed-ms effective-ms
                           :min-bytes-per-sec floor})

                        :else
                        (let [n (.read in buf)]
                          (cond
                            (neg? n) {:ok? true :bytes (.toByteArray out) :truncated? false}
                            (> (+ total n) limit) (do
                                                    (when (> limit total)
                                                      (.write out buf 0 (int (- limit total))))
                                                    {:ok? true :bytes (.toByteArray out) :truncated? true})
                            :else (do
                                    (.write out buf 0 (int n))
                                    (recur (+ total n))))))))]
              (try (.close in) (catch Exception _ nil))
              res)))
        (catch IOException e
          {:ok? false :error :io :message (or (.getMessage e) "I/O error")})))))

(defn- response-returned?
  "Follow/stop decision shared with the redirect loop: true when a response
  with `status` and `location` will be returned to the caller rather than
  followed or turned into a redirect error. For a followed 3xx with a
  `Location`, the only stop is a valid fragment-only location resolving to the
  current href with a different fragment; every other followed redirect (or
  invalid Location) discards the body without reading it."
  [cur status location follow? idn?]
  (cond
    (not (contains? redirect-statuses status)) true
    (not follow?) true
    (nil? location) true
    :else
    (let [res (resolve-location-with-idn cur location idn?)]
      (and (:ok? res)
           (let [next-url (:url res)]
             (and (= (:href cur) (:href next-url))
                  (not= (:fragment cur) (:fragment next-url))))))))

(defn- handle-response
  "Runs inside the HttpClient response handler. Verifies the peer address
  first, then reads (bounded) or discards the entity. `opts` is the effective
  per-call options map (instance options merged with whitelisted call opts).
  `will-return?` is the redirect loop's follow/stop decision for this response;
  3xx bodies are read in request mode only when the response will be returned."
  [^HttpContext ctx ^ClassicHttpResponse resp opts method hop-deadline budget-deadline
   resolve-only? will-return?]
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
            location-invalid? (and (string? location)
                                   (or (str/blank? location)
                                       (has-control-chars? location)))
            read-body? (and (not resolve-only?)
                            (not= "HEAD" method)
                            (will-return? status location))]
        (cond
          location-invalid?
          (do
            (abort-entity! entity)
            {:invalid-location true
             :message (if (has-control-chars? location)
                        "redirect Location header contains control characters"
                        "redirect Location header is empty or whitespace")})

          read-body?
          (let [allowed-content-types (:content-types opts)
                content-type (normalize-media-type (get hdrs "content-type"))
                content-type-ok? (or (nil? allowed-content-types)
                                     (contains? allowed-content-types content-type))]
            (if-not content-type-ok?
              (do
                (abort-entity! entity)
                {:content-type-not-allowed true
                 :content-type content-type})
              (let [r (read-bounded entity (:max-response-bytes opts) hop-deadline
                                    (:body-timeout-ms opts) (:min-body-bytes-per-sec opts))]
                (cond
                  (:ok? r)
                  {:status status
                   :headers hdrs
                   :location location
                   :body (if (= :bytes (:as opts))
                           (:bytes r)
                           (String. ^bytes (:bytes r) StandardCharsets/UTF_8))
                   :truncated? (:truncated? r)
                   :peer-address (.getHostAddress inet)
                   :method method}

                  (= :body-timeout (:error r))
                  {:body-timeout-exceeded true
                   :elapsed-ms (:elapsed-ms r)}

                  (= :throughput (:error r))
                  {:throughput-too-low true
                   :bytes (:bytes r)
                   :elapsed-ms (:elapsed-ms r)
                   :min-bytes-per-sec (:min-bytes-per-sec r)}

                  (= :deadline (:error r))
                  {:deadline-exceeded true
                   :budget-limited? (>= (long hop-deadline) (long budget-deadline))}

                  :else
                  {:io-error (:message r)}))))

          :else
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
        header-limit? (some (fn [^Throwable c]
                              (let [m (.getMessage c)]
                                (when (string? m)
                                  (or (re-find #"(?i)Maximum header count" m)
                                      (re-find #"(?i)Maximum line length" m)))))
                            chain)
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

      header-limit?
      {:code :ssrf/connection-failed
       :message (str "response header limit exceeded: "
                     (or message "HTTP/1.1 header or line limit exceeded"))}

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
  computed once per hop so a HEAD -> GET fallback cannot extend it.
  `will-return?` is the redirect loop's follow/stop decision, passed to the
  response handler so only final responses have their bodies read."
  [client call-opts cur method headers body budget-deadline hop-deadline resolve-only?
   hop-cache will-return?]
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
            req (make-hop-request (:uri cur) method headers timeout-ms body)
            ctx (HttpClientContext/create)
            handler (reify HttpClientResponseHandler
                      (handleResponse [_ resp]
                        (let [^ClassicHttpResponse r resp]
                          (handle-response ctx r call-opts method hop-deadline budget-deadline
                                           resolve-only? will-return?))))
            executor ^Executor (:executor client)
            task (FutureTask.
                  ^Callable (fn []
                              (binding [*hop-resolution-cache* hop-cache
                                        *hop-blocked-info* blocked-info]
                                (.execute ^CloseableHttpClient (:client client)
                                          ^ClassicHttpRequest req
                                          ^HttpContext ctx
                                          ^HttpClientResponseHandler handler))))
            submitted (try
                        (.execute executor task)
                        {:ok? true :future task}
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
                  (:invalid-location res)
                  (do
                    (try (.cancel ^HttpUriRequestBase req) (catch Exception _ nil))
                    {:ok? false
                     :error {:code :ssrf/bad-redirect
                             :message (or (:message res)
                                          "invalid redirect Location header")}})

                  (:content-type-not-allowed res)
                  (do
                    (try (.cancel ^HttpUriRequestBase req) (catch Exception _ nil))
                    {:ok? false
                     :error {:code :ssrf/content-type-not-allowed
                             :message (if-let [ct (:content-type res)]
                                        (str "response content-type " (pr-str ct)
                                             " is not allowed")
                                        "response content-type header is missing or not allowed")
                             :content-type (:content-type res)}})

                  (:body-timeout-exceeded res)
                  (do
                    (try (.cancel ^HttpUriRequestBase req) (catch Exception _ nil))
                    {:ok? false
                     :error {:code :ssrf/timeout
                             :message (str "response body read timed out after "
                                           (:elapsed-ms res) "ms")}})

                  (:throughput-too-low res)
                  (do
                    (try (.cancel ^HttpUriRequestBase req) (catch Exception _ nil))
                    {:ok? false
                     :error {:code :ssrf/timeout
                             :message (str "response body throughput below minimum ("
                                           (:bytes res) " bytes in " (:elapsed-ms res)
                                           "ms; minimum " (:min-bytes-per-sec res)
                                           " bytes/sec)")}})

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
  [client call-opts cur method headers body budget-deadline resolve-only? will-return?]
  (let [hop-cache (atom {})
        now (System/currentTimeMillis)
        hop-timeout (long (:hop-timeout-ms call-opts))
        hop-deadline (min (long budget-deadline) (saturating-add now hop-timeout))
        r (execute-hop client call-opts cur method headers body budget-deadline hop-deadline
                       resolve-only? hop-cache will-return?)]
    (if (and (:ok? r)
             resolve-only?
             (= "HEAD" method)
             (contains? #{405 501} (get-in r [:response :status])))
      (execute-hop client call-opts cur "GET" headers nil budget-deadline hop-deadline
                   true hop-cache will-return?)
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

    (not (instance? Executor (:executor client)))
    {:ok? false :code :ssrf/invalid-client :message "invalid client"}

    (not (map? (:opts client)))
    {:ok? false :code :ssrf/invalid-client :message "invalid client"}

    :else {:ok? true}))

(defn- validate-call-opts
  "Validate per-call options against the whitelist and return the single
  effective options map used for the rest of the request. Per-call `:headers`
  are validated on their own (so case-insensitive duplicates and forbidden
  names inside that map are rejected) and then merged over the client default
  headers; per-call values win and values are never appended."
  [base-opts opts mode]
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
              body-timeout (check-optional-positive-long :body-timeout-ms (:body-timeout-ms candidate))
              min-body-rate (check-optional-positive-number :min-body-bytes-per-sec
                                                            (:min-body-bytes-per-sec candidate))
              as (check-as (:as candidate))
              content-types (check-content-types (:content-types candidate))
              idn (check-idn-option opts (boolean (:idn? base-opts)))
              max-red (check-nonneg-long :max-redirects (:max-redirects candidate))
              max-bytes (check-nonneg-long :max-response-bytes (:max-response-bytes candidate))
              max-request (check-positive-long :max-request-bytes (:max-request-bytes candidate))
              follow (check-boolean :follow-redirects? (:follow-redirects? candidate))
              call-headers (normalize-request-headers (:headers opts))
              headers (if (:ok? call-headers)
                        {:ok? true
                         :headers (merge (:headers base-opts) (:headers call-headers))}
                        call-headers)
              method (normalize-method (:allowed-methods base-opts) (:method candidate))
              raw-body (:body candidate)
              body-check (cond
                           (not (:ok? max-request))
                           max-request

                           (not (:ok? method))
                           {:ok? true :value nil}

                           (some? raw-body)
                           (cond
                             (= mode :resolve-redirects)
                             (invalid-option ":body is not supported with resolve-redirects")

                             (not= "POST" (:value method))
                             (invalid-option (str ":body is only supported for POST requests; "
                                                  "enable :post in :allowed-methods"))

                             :else
                             (normalize-request-body raw-body (:value max-request)))

                           :else
                           {:ok? true :value nil})]
          (if-let [bad (some #(when-not (:ok? %) %)
                             [budget hop body-timeout min-body-rate as content-types idn
                              max-red max-bytes max-request follow headers method body-check])]
            bad
            {:ok? true
             :call-opts (-> candidate
                            (dissoc :body)
                            (assoc :budget-ms (:value budget)
                                   :hop-timeout-ms (:value hop)
                                   :body-timeout-ms (:value body-timeout)
                                   :min-body-bytes-per-sec (:value min-body-rate)
                                   :as (:value as)
                                   :content-types (:value content-types)
                                   :idn? (:value idn)
                                   :max-redirects (:value max-red)
                                   :max-response-bytes (:value max-bytes)
                                   :max-request-bytes (:value max-request)
                                   :body-bytes (:value body-check)
                                   :follow-redirects? (:value follow)
                                   :headers (:headers headers)
                                   :method (:value method)))}))))))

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
            checked (validate-call-opts base-opts (if (map? opts) opts {:url nil}) mode)]
        (if-not (:ok? checked)
          (let [e (:error checked)]
            (error-result (:code e) (:message e) [] nil (dissoc e :code :message)))
          (let [call-opts (:call-opts checked)
                length-error (url/check-url-length (:url call-opts))
                idn? (boolean (:idn? call-opts))
                parsed-res (cond
                             length-error
                             length-error

                             idn?
                             (let [prep (normalize-idn-url (:url call-opts))]
                               (if (:ok? prep)
                                 (url/parse-url (:value prep))
                                 prep))

                             :else
                             (url/parse-url (:url call-opts)))]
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
                                     (:method call-opts))
                    initial-body (when (= mode :request)
                                   (:body-bytes call-opts))]
                (loop [cur (:url parsed-res)
                       hops []
                       redirects 0
                       headers initial-headers
                       method initial-method
                       body initial-body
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
                      (let [host-gate (host-policy-gate (:host cur) call-opts)
                            gate (if (:ok? host-gate)
                                   (check-literal-host call-opts (:host cur) (:ip cur))
                                   host-gate)]
                        (if-not (:ok? gate)
                          (let [e (:error gate)]
                            {:ok? false
                             :error (merge e {:hop hop-no :url href :host (:host cur)})
                             :hops (conj done-hops {:url href :status nil :method method :blocked true})
                             :final-url href})
                          (let [resolve-only? (= mode :resolve-redirects)
                                will-return? (fn [status location]
                                               (response-returned? cur status location follow? idn?))
                                attempt (execute-hop-with-fallback client call-opts cur method headers body
                                                                   deadline resolve-only? will-return?)]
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
                                  (let [res (resolve-location-with-idn cur location idn?)]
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
                                                            (next-method status (:method resp)))
                                                  body' (when (contains? body-methods method') body)
                                                  non-empty-body? (and (some? body')
                                                                       (pos? (alength ^bytes body')))
                                                  body-refused? (and cross?
                                                                     (contains? #{307 308} status)
                                                                     non-empty-body?)]
                                              (if body-refused?
                                                (error-result :ssrf/redirect-body-refused
                                                              (str "refusing to replay request body across origins to " next-href)
                                                              hops' href
                                                              {:hop (inc (count hops'))
                                                               :url next-href
                                                               :host (:host next-url)})
                                                (recur next-url
                                                       hops'
                                                       (inc redirects)
                                                       headers'
                                                       method'
                                                       body'
                                                       (conj visited href))))))))))))))))))))))))))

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
    :method               :get (default), :head, or :post when :post is
                          enabled via the client's :allowed-methods
                          (\"GET\" / \"HEAD\" / \"POST\" accepted)
    :headers              map of header names (string/keyword) to string values;
                          merged with client default headers case-insensitively,
                          per-call values override defaults, duplicate names
                          within one map return :ssrf/invalid-header
    :body                 optional request body for POST only: a string
                          (UTF-8 encoded) or byte[] (copied snapshot);
                          streams and other types are rejected. Same-origin
                          307/308 redirects replay the snapshot; 301/302/303
                          drop it and switch to GET; cross-origin 307/308 with a
                          non-empty body fail with :ssrf/redirect-body-refused.
    :max-redirects        override client default
    :budget-ms            override client default
    :max-response-bytes   override client default
    :max-request-bytes    override client default request-body byte cap
    :hop-timeout-ms       override client default (absolute per-hop deadline)
    :body-timeout-ms      override client default (max body-read time after headers)
    :min-body-bytes-per-sec override client default (minimum average body
                          throughput floor after a short grace period)
    :as                   :string (default, UTF-8 decoded) or :bytes (byte[])
    :content-types        optional collection of allowed response media types
                          (case-insensitive, parameters ignored)
    :idn?                 default false; allow and normalize Unicode IDN hosts
                          to punycode A-labels via Java IDN (UTS #46-style)
    :follow-redirects?    default true; false returns the 3xx response as-is,
                          including its bounded body

  Instance-level options such as `:resolver`, `:allow-loopback?`,
  `:allow-addresses`, `:allowed-hosts`, `:blocked-hosts`, `:allowed-cidrs` and
  `:blocked-cidrs` are not accepted per call and return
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
  structured shape as `request` (without `:body`). A per-call `:body` is
  rejected with :ssrf/invalid-option. Never throws."
  ([client opts-or-url] (run-request client (coerce-opts opts-or-url) :resolve-redirects))
  ([client url opts] (run-request client (assoc (coerce-opts opts) :url url) :resolve-redirects)))
