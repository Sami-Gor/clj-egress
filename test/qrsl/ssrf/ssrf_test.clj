(ns qrsl.ssrf.ssrf-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [qrsl.ssrf.client :as client]
            [qrsl.ssrf.core :as ssrf]
            [qrsl.ssrf.ip :as ip]
            [qrsl.ssrf.test-support :as ts]
            [qrsl.ssrf.url :as qurl])
  (:import (com.sun.net.httpserver Headers HttpHandler HttpsConfigurator HttpsExchange HttpsServer)
           (java.io IOException)
           (java.net InetAddress ServerSocket Socket)
           (java.nio.charset StandardCharsets)
           (java.security KeyStore)
           (java.util Locale)
           (java.util.concurrent Callable Executor ExecutorService Executors
                                 FutureTask ThreadFactory ThreadPoolExecutor
                                 TimeUnit)
           (javax.net.ssl ExtendedSSLSession KeyManagerFactory SNIHostName SSLContext)
           (org.apache.hc.client5.http.impl.io PoolingHttpClientConnectionManager)
           (org.apache.hc.core5.http HttpConnection)
           (org.apache.hc.core5.http.io HttpConnectionFactory)))

;; ---------------------------------------------------------------------------
;; Shared local HTTP server (127.0.0.1, ephemeral port)
;; ---------------------------------------------------------------------------

(def ^:private port-atom (atom nil))
(def ^:private server-atom (atom nil))
(def ^:private echo-request-hits (atom 0))

(def ^:private echoed-request-headers
  [["authorization" "Authorization"]
   ["cookie" "Cookie"]
   ["host" "Host"]
   ["user-agent" "User-Agent"]
   ["accept-encoding" "Accept-Encoding"]
   ["connection" "Connection"]
   ["x-default" "X-Default"]
   ["x-call" "X-Call"]
   ["x-mixed" "X-Mixed"]
   ["x-extra" "X-Extra"]
   ["te" "TE"]
   ["upgrade" "Upgrade"]
   ["transfer-encoding" "Transfer-Encoding"]
   ["proxy-connection" "Proxy-Connection"]
   ["trailer" "Trailer"]
   ["content-length" "Content-Length"]
   ["expect" "Expect"]])

(defn- header-echo-body [ex]
  (str/join "\n"
            (map (fn [[k header-name]]
                   (str k "=" (or (ts/header-value ex header-name) "none")))
                 echoed-request-headers)))

(defn- parse-header-echo [body]
  (into {}
        (map (fn [line]
               (let [[k v] (str/split line #"=" 2)]
                 [(str/lower-case k) v])))
        (str/split-lines body)))

(defn- send-redirect-with-body [^com.sun.net.httpserver.HttpExchange ex status location body]
  (when location
    (.set (.getResponseHeaders ex) "Location" location))
  (ts/send-response ex status body))

(defn- send-trickle-response
  "Send headers immediately with a fixed Content-Length, then write `total`
  body bytes one at a time with `delay-ms` between bytes."
  [^com.sun.net.httpserver.HttpExchange ex total delay-ms]
  (.sendResponseHeaders ex 200 (int total))
  (let [os (.getResponseBody ex)]
    (try
      (loop [i 0]
        (when (< i total)
          (.write os (int \a))
          (.flush os)
          (when (< (inc i) total)
            (let [interrupted? (try
                                 (Thread/sleep (long delay-ms))
                                 false
                                 (catch InterruptedException _ true))]
              (when-not interrupted?
                (recur (inc i)))))))
      (catch IOException _ nil)
      (finally
        (try (.close os) (catch Exception _ nil))
        (try (.close ex) (catch Exception _ nil))))))

(defn- send-typed-response [^com.sun.net.httpserver.HttpExchange ex status content-type body]
  (when content-type
    (.set (.getResponseHeaders ex) "Content-Type" content-type))
  (ts/send-response ex status body))

(defn- read-request-body
  "Read and return the full request body as a byte array."
  ^bytes [^com.sun.net.httpserver.HttpExchange ex]
  (let [^java.io.InputStream in (.getRequestBody ex)]
    (with-open [in in]
      (.readAllBytes in))))

(def ^:private binary-bytes
  (byte-array (map unchecked-byte [0 1 2 127 128 254 255 65 66 67])))

(defn- make-handler [port-ref]
  (fn [^com.sun.net.httpserver.HttpExchange ex]
    (let [p (ts/path ex)
          method (.getRequestMethod ex)]
      (cond
        (= p "/ok") (ts/send-response ex 200 "hello")
        (= p "/many-headers")
        (do
          (let [^Headers hdrs (.getResponseHeaders ex)]
            (doseq [i (range 250)]
              (.add hdrs (str "X-Header-" i) "value")))
          (ts/send-response ex 200 "many-headers"))
        (= p "/long-header")
        (do
          (let [^Headers hdrs (.getResponseHeaders ex)]
            (.add hdrs "X-Long" (apply str (repeat 9000 "a"))))
          (ts/send-response ex 200 "long-header"))
        (= p "/big") (ts/send-response ex 200 (apply str (repeat 1000 "a")))
        (= p "/echo-auth") (ts/send-response ex 200 (str "auth=" (or (ts/header-value ex "Authorization") "none")))
        (= p "/echo-host") (ts/send-response ex 200 (str "host=" (or (ts/header-value ex "Host") "none")))
        (= p "/echo-headers") (ts/send-response ex 200 (header-echo-body ex))
        (= p "/echo-request")
        (do
          (swap! echo-request-hits inc)
          (ts/send-response ex 200 (read-request-body ex)))
        (= p "/echo-request-meta")
        (let [^bytes b (read-request-body ex)]
          (ts/send-response ex 200
                            (str "method=" method
                                 "|len=" (alength b)
                                 "|ct=" (or (ts/header-value ex "Content-Type") "none")
                                 "|te=" (or (ts/header-value ex "Transfer-Encoding") "none")
                                 "|cl=" (or (ts/header-value ex "Content-Length") "none")
                                 "|body=" (String. b StandardCharsets/UTF_8))))
        (str/starts-with? p "/redir-post/")
        (let [status (parse-long (subs p 12))]
          (ts/send-redirect ex status "/echo-request-meta"))
        (= p "/redir-cross-307") (ts/send-redirect ex 307 (str "http://b.test:" @port-ref "/echo-request"))
        (= p "/redir-cross-308") (ts/send-redirect ex 308 (str "http://b.test:" @port-ref "/echo-request"))
        (= p "/redir-post-private")
        (ts/send-redirect ex 303 (str "http://10.0.0.1:" @port-ref "/echo-request"))
        (= p "/no-read-upload")
        (do
          (try (Thread/sleep 1200) (catch InterruptedException _ nil))
          (try (.close ex) (catch Exception _ nil)))
        (= p "/redir-same") (ts/send-redirect ex 302 "/echo-auth")
        (= p "/redir-same-headers") (ts/send-redirect ex 302 "/echo-headers")
        (= p "/redir-cross") (ts/send-redirect ex 302 (str "http://b.test:" @port-ref "/echo-auth"))
        (= p "/redir-cross-headers") (ts/send-redirect ex 302 (str "http://b.test:" @port-ref "/echo-headers"))
        (= p "/redirect-with-body") (send-redirect-with-body ex 302 "/ok" "redirect-body")
        (= p "/redirect-with-big-body") (send-redirect-with-body ex 302 "/ok" (apply str (repeat 500 "r")))
        (= p "/no-location-big-body") (send-redirect-with-body ex 302 nil (apply str (repeat 500 "n")))
        (= p "/fragment-only-body") (send-redirect-with-body ex 302 "#section" (apply str (repeat 500 "f")))
        (= p "/body-chain-1") (send-redirect-with-body ex 302 "/body-chain-2" (apply str (repeat 500 "x")))
        (= p "/body-chain-2") (send-redirect-with-body ex 302 "/ok" (apply str (repeat 500 "y")))
        (= p "/idn-redir-to-punycode") (ts/send-redirect ex 302 (str "http://xn--bcher-kva.example:" @port-ref "/echo-auth"))
        (= p "/idn-redir-to-unicode") (ts/send-redirect ex 302 (str "http://bücher.example:" @port-ref "/echo-auth"))
        (= p "/idn-redir-cross") (ts/send-redirect ex 302 (str "http://xn--mnchen-3ya.example:" @port-ref "/echo-auth"))
        (= p "/redir-protocol-relative") (ts/send-redirect ex 302 (str "//b.test:" @port-ref "/echo-auth"))
        (= p "/redir-protocol-relative-same") (ts/send-redirect ex 302 (str "//a.test:" @port-ref "/echo-auth"))
        (= p "/redir-protocol-relative-private") (ts/send-redirect ex 302 (str "//10.0.0.1:" @port-ref "/ok"))
        (= p "/redir-empty-location") (ts/send-redirect ex 302 "")
        (= p "/redir-whitespace-location") (ts/send-redirect ex 302 "   ")
        (= p "/redir-trailing-dot") (ts/send-redirect ex 302 (str "http://example.:" @port-ref "/ok"))
        (= p "/redir-double-dot") (ts/send-redirect ex 302 (str "http://foo..bar:" @port-ref "/ok"))
        (= p "/redir-idn-trailing-dot") (ts/send-redirect ex 302 (str "http://bücher.example.:" @port-ref "/ok"))
        (= p "/r1") (ts/send-redirect ex 302 "/r2")
        (= p "/r2") (ts/send-redirect ex 302 "/ok")
        (= p "/loop") (ts/send-redirect ex 302 "/loop")
        (= p "/redir-js") (ts/send-redirect ex 302 "javascript:alert(1)")
        (= p "/redir-ftp") (ts/send-redirect ex 302 "ftp://127.0.0.1/x")
        (= p "/no-location") (ts/send-response ex 302 "")
        (= p "/query-only") (if (= "changed=1" (.getRawQuery (.getRequestURI ex)))
                              (ts/send-response ex 200 "query-ok")
                              (ts/send-redirect ex 302 "?changed=1"))
        (= p "/fragment-only") (ts/send-redirect ex 302 "#section")
        (= p "/head-405") (if (= method "HEAD")
                            (ts/send-response ex 405 "")
                            (ts/send-response ex 200 "get-fallback"))
        (str/starts-with? p "/head-redirect/")
        (let [status (parse-long (subs p 15))]
          (if (= method "HEAD")
            (ts/send-response ex status "")
            (ts/send-redirect ex 302 "/head-required")))
        (= p "/head-required") (if (= method "HEAD")
                                 (ts/send-response ex 200 "head-ok")
                                 (ts/send-response ex 405 "head-only"))
        (= p "/echo-method") (ts/send-response ex 200 (str "method=" method))
        (str/starts-with? p "/redir-status/")
        (let [status (parse-long (subs p 14))]
          (ts/send-redirect ex status "/echo-method"))
        (str/starts-with? p "/chain/")
        (let [n (parse-long (subs p 7))]
          (if (< n 9)
            (ts/send-redirect ex 302 (str "/chain/" (inc n)))
            (ts/send-response ex 200 "end")))
        (= p "/slow") (do (Thread/sleep 1500)
                          (ts/send-response ex 200 "late"))
        (= p "/very-slow")
        (do (try (Thread/sleep 6000)
                 (catch InterruptedException _ nil))
            (try (ts/send-response ex 200 "late")
                 (catch Exception _ nil)))
        (= p "/trickle-body") (send-trickle-response ex 30 100)
        (= p "/drip-body") (send-trickle-response ex 100 50)
        (= p "/binary") (ts/send-response ex 200 binary-bytes)
        (= p "/binary-big") (ts/send-response ex 200 (byte-array (map unchecked-byte (range 200 250))))
        (= p "/typed-html") (send-typed-response ex 200 "Text/HTML; charset=UTF-8" "html-body")
        (= p "/typed-json") (send-typed-response ex 200 "application/json" "{\"ok\":true}")
        (= p "/typed-png") (send-typed-response ex 200 "image/png" "png-body")
        (= p "/untyped") (send-typed-response ex 200 nil "no-type")
        :else (ts/send-response ex 404 "not found")))))

(defn- start-fixture []
  (let [state (ts/start-server (make-handler port-atom))]
    (reset! port-atom (:port state))
    (reset! server-atom state)))

(use-fixtures
  :once
  (fn [f]
    (start-fixture)
    (try (f)
         (finally
           (ts/stop-server @server-atom)
           (reset! server-atom nil)
           (reset! port-atom nil)))))

(defn- resolver [host]
  (case host
    "a.test" [(InetAddress/getByName "127.0.0.1")]
    "b.test" [(InetAddress/getByName "127.0.0.1")]
    (InetAddress/getAllByName ^String host)))

(defn- base-opts []
  {:allow-loopback? true
   :resolver resolver
   :hop-timeout-ms 1000
   :budget-ms 4000})

(def ^:private var-resolver-calls (atom 0))

(defn- var-resolver [_host]
  (swap! var-resolver-calls inc)
  [(InetAddress/getByName "127.0.0.1")])

(defn- with-client [opts f]
  (let [c (ssrf/make-client opts)]
    (try (f c) (finally (ssrf/close! c)))))

(defn- url [host path]
  (str "http://" host ":" @port-atom path))

(defn- pool-leased-zero?
  "Poll the connection pool for up to 5 seconds until no connection is leased."
  [client]
  (let [^PoolingHttpClientConnectionManager cm (:conn-manager client)
        deadline (+ (System/nanoTime) 5000000000)]
    (loop []
      (let [leased (.getLeased (.getTotalStats cm))]
        (cond
          (zero? leased) true
          (> (System/nanoTime) deadline) false
          :else (do (Thread/sleep 20) (recur)))))))

(defn- daemon-tf [prefix]
  (let [counter (atom 0)]
    (reify ThreadFactory
      (newThread [_ r]
        (let [^Thread t (Thread. ^Runnable r)]
          (.setName t (str prefix (swap! counter inc)))
          (.setDaemon t true)
          t)))))

(defn- post-opts []
  (assoc (base-opts) :allowed-methods #{:get :head :post}))

(defn- parse-request-meta [s]
  (when-let [[_ method len ct te cl body]
             (re-matches #"method=([^|]*)\|len=([^|]*)\|ct=([^|]*)\|te=([^|]*)\|cl=([^|]*)\|body=(.*)"
                         (str s))]
    {:method method
     :len (parse-long len)
     :content-type ct
     :transfer-encoding te
     :content-length cl
     :body body}))

(defn- connected-loopback-socket []
  (let [^ServerSocket ss (ServerSocket. 0)
        port (.getLocalPort ss)
        ^Socket sock (Socket. "127.0.0.1" port)
        ^Socket accepted (.accept ss)]
    (.close ss)
    [sock accepted]))

;; ---------------------------------------------------------------------------
;; Happy path and redirects
;; ---------------------------------------------------------------------------

(deftest basic-get-test
  (with-client (base-opts)
    (fn [c]
      (let [r (ssrf/request c (url "a.test" "/ok"))]
        (is (true? (:ok? r)))
        (is (= 200 (:status r)))
        (is (= "hello" (:body r)))
        (is (false? (:truncated? r)))
        (is (= (url "a.test" "/ok") (:final-url r)))
        (is (= 1 (count (:hops r))))
        (is (= "127.0.0.1" (get-in r [:hops 0 :peer-ip])) "post-connect peer IP is captured")
        (is (= "GET" (get-in r [:hops 0 :method])))))))

(deftest multi-hop-redirect-test
  (with-client (base-opts)
    (fn [c]
      (let [r (ssrf/request c (url "a.test" "/r1"))]
        (is (true? (:ok? r)))
        (is (= 200 (:status r)))
        (is (= "hello" (:body r)))
        (is (= (url "a.test" "/ok") (:final-url r)))
        (is (= 3 (count (:hops r))))
        (is (= [302 302 200] (mapv :status (:hops r))))))))

(deftest max-redirects-test
  (testing "redirect chain longer than the cap is refused"
    (with-client (assoc (base-opts) :max-redirects 2)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/chain/0"))]
          (is (false? (:ok? r)))
          (is (= :ssrf/too-many-redirects (get-in r [:error :code])))
          (is (= 3 (count (:hops r))))
          (is (= [302 302 302] (mapv :status (:hops r))))
          (is (= 3 (get-in r [:error :hop])))))))

  (testing "a chain within the cap completes"
    (with-client (assoc (base-opts) :max-redirects 10)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/chain/0"))]
          (is (true? (:ok? r)))
          (is (= 200 (:status r)))
          (is (= "end" (:body r)))
          (is (= 10 (count (:hops r)))))))))

(deftest max-response-bytes-test
  (testing "body larger than the cap is truncated"
    (with-client (assoc (base-opts) :max-response-bytes 100)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/big"))]
          (is (true? (:ok? r)))
          (is (= 200 (:status r)))
          (is (true? (:truncated? r)))
          (is (= 100 (count (:body r))))))))

  (testing "body within the cap is not marked truncated"
    (with-client (assoc (base-opts) :max-response-bytes 100)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/ok"))]
          (is (false? (:truncated? r)))
          (is (= "hello" (:body r))))))))

(deftest cross-origin-authorization-stripping-test
  (with-client (assoc (base-opts) :headers {"Authorization" "Bearer secret"})
    (fn [c]
      (testing "same-origin redirect keeps Authorization"
        (let [r (ssrf/request c (url "a.test" "/redir-same"))]
          (is (true? (:ok? r)))
          (is (= "auth=Bearer secret" (:body r)))))

      (testing "cross-origin redirect strips Authorization"
        (let [r (ssrf/request c (url "a.test" "/redir-cross"))]
          (is (true? (:ok? r)))
          (is (= "auth=none" (:body r)))
          (is (= (url "b.test" "/echo-auth") (:final-url r))))))))

(deftest budget-enforcement-test
  (let [started (System/nanoTime)]
    (with-client (assoc (base-opts) :budget-ms 300 :hop-timeout-ms 2000)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/very-slow"))
              elapsed-ms (/ (- (System/nanoTime) started) 1e6)]
          (is (false? (:ok? r)))
          (is (= :ssrf/budget-exhausted (get-in r [:error :code])))
          ;; Timing assertion is deliberately generous: the fixture holds for
          ;; 6000 ms, while the 300 ms budget must finish well before that.
          ;; 3000 ms (10x the budget) tolerates slow/loaded CI schedulers and
          ;; still fails if the budget is not enforced.
          (is (< elapsed-ms 3000)
              (str "budget should fire well before the 6000 ms fixture, took " elapsed-ms "ms"))

          (testing "connection is released / no socket leak: a follow-up request succeeds"
            (let [r2 (ssrf/request c (assoc {:url (url "a.test" "/ok")} :budget-ms 2000))]
              (is (true? (:ok? r2)))
              (is (= "hello" (:body r2)))))

          (testing "pool shows no leased connections after cancellation"
            ;; Poll with a 5 s deadline rather than a fixed iteration count so
            ;; slow CI runners have time to release the cancelled connection.
            (let [^PoolingHttpClientConnectionManager cm (:conn-manager c)
                  deadline (+ (System/nanoTime) 5000000000)]
              (loop []
                (let [leased (.getLeased (.getTotalStats cm))]
                  (cond
                    (zero? leased) (is (zero? leased))
                    (> (System/nanoTime) deadline)
                    (is (zero? leased) (str "connections still leased after 5s: " leased))
                    :else (do (Thread/sleep 20) (recur))))))))))))

(deftest body-timeout-trickle-test
  (testing "client :body-timeout-ms aborts a trickling body with :ssrf/timeout"
    (with-client (assoc (base-opts)
                        :hop-timeout-ms 3000
                        :budget-ms 6000
                        :body-timeout-ms 300)
      (fn [c]
        (let [started (System/nanoTime)
              r (ssrf/request c (url "a.test" "/trickle-body"))
              elapsed-ms (/ (- (System/nanoTime) started) 1e6)]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/timeout (get-in r [:error :code])) (pr-str r))
          (is (= 1 (get-in r [:error :hop])) (pr-str r))
          (is (= (url "a.test" "/trickle-body") (get-in r [:error :url])) (pr-str r))
          (is (= "a.test" (get-in r [:error :host])) (pr-str r))
          (is (string? (get-in r [:error :message])) (pr-str r))
          (is (= 1 (count (:hops r))) (pr-str r))
          (is (= (url "a.test" "/trickle-body") (:final-url r)) (pr-str r))
          (is (< elapsed-ms 2500)
              (str "body timeout should fire well before the 3s response completes, took "
                   elapsed-ms "ms"))
          (is (pool-leased-zero? c) "aborted connection must not remain leased")
          (testing "a follow-up request succeeds after the aborted body"
            (let [r2 (ssrf/request c (url "a.test" "/ok") {:body-timeout-ms 1000})]
              (is (true? (:ok? r2)) (pr-str r2))
              (is (= "hello" (:body r2)))))))))

  (testing "per-call :body-timeout-ms overrides a longer client default"
    (with-client (assoc (base-opts)
                        :hop-timeout-ms 3000
                        :budget-ms 6000
                        :body-timeout-ms 5000)
      (fn [c]
        (let [started (System/nanoTime)
              r (ssrf/request c (url "a.test" "/trickle-body") {:body-timeout-ms 300})
              elapsed-ms (/ (- (System/nanoTime) started) 1e6)]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/timeout (get-in r [:error :code])) (pr-str r))
          (is (< elapsed-ms 2500))))))

  (testing ":budget-ms outer ceiling wins when shorter than :body-timeout-ms"
    (with-client (assoc (base-opts)
                        :hop-timeout-ms 5000
                        :budget-ms 5000
                        :body-timeout-ms 5000)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/trickle-body") {:budget-ms 250})]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/budget-exhausted (get-in r [:error :code])) (pr-str r)))))))

(deftest min-body-bytes-per-sec-test
  (testing "slow body drip below the per-call throughput floor aborts with :ssrf/timeout"
    (with-client (assoc (base-opts) :hop-timeout-ms 3000 :budget-ms 6000)
      (fn [c]
        (let [started (System/nanoTime)
              r (ssrf/request c (url "a.test" "/drip-body") {:min-body-bytes-per-sec 100})
              elapsed-ms (/ (- (System/nanoTime) started) 1e6)]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/timeout (get-in r [:error :code])) (pr-str r))
          (is (= 1 (get-in r [:error :hop])) (pr-str r))
          (is (= (url "a.test" "/drip-body") (get-in r [:error :url])) (pr-str r))
          (is (string? (get-in r [:error :message])) (pr-str r))
          (is (= 1 (count (:hops r))) (pr-str r))
          (is (< elapsed-ms 2500)
              (str "throughput floor should abort promptly after the grace period, took "
                   elapsed-ms "ms"))
          (is (pool-leased-zero? c) "aborted connection must not remain leased")
          (testing "a follow-up request succeeds after the aborted body"
            (let [r2 (ssrf/request c (url "a.test" "/ok"))]
              (is (true? (:ok? r2)) (pr-str r2))
              (is (= "hello" (:body r2)))))))))

  (testing "client :min-body-bytes-per-sec applies when no per-call override is supplied"
    (with-client (assoc (base-opts)
                        :hop-timeout-ms 3000
                        :budget-ms 6000
                        :min-body-bytes-per-sec 100)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/drip-body"))]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/timeout (get-in r [:error :code])) (pr-str r)))))))

(deftest body-protection-fast-response-test
  (with-client (assoc (base-opts)
                      :hop-timeout-ms 3000
                      :budget-ms 6000
                      :body-timeout-ms 1000
                      :min-body-bytes-per-sec 100)
    (fn [c]
      (testing "normal fast/small response is not rejected"
        (let [r (ssrf/request c (url "a.test" "/ok"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 200 (:status r)))
          (is (= "hello" (:body r)))
          (is (false? (:truncated? r)))))

      (testing "max-response-bytes truncation still works with body protections enabled"
        (let [r (ssrf/request c (url "a.test" "/big") {:max-response-bytes 100})]
          (is (true? (:ok? r)) (pr-str r))
          (is (true? (:truncated? r)))
          (is (= 100 (count (:body r))))))

      (testing "HEAD and resolve-redirects remain bodyless with protections enabled"
        (let [rh (ssrf/request c (url "a.test" "/ok") {:method :head})]
          (is (true? (:ok? rh)) (pr-str rh))
          (is (= "" (:body rh))))
        (let [rr (ssrf/resolve-redirects c (url "a.test" "/r1"))]
          (is (true? (:ok? rr)) (pr-str rr))
          (is (not (contains? rr :body))))))))

(deftest bytes-body-representation-test
  (testing "default :as :string keeps UTF-8 string behavior"
    (with-client (base-opts)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/ok"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (string? (:body r)))
          (is (= "hello" (:body r)))))))

  (testing "client :as :bytes returns raw byte[] including non-UTF-8 bytes"
    (with-client (assoc (base-opts) :as :bytes)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/binary"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (bytes? (:body r)) (str "expected byte[] got " (class (:body r))))
          (is (java.util.Arrays/equals binary-bytes (:body r)))
          (is (false? (:truncated? r)))
          (is (false? (get-in r [:hops 0 :truncated?])))))))

  (testing ":as :bytes respects :max-response-bytes truncation flags"
    (with-client (assoc (base-opts) :as :bytes :max-response-bytes 10)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/binary-big"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (bytes? (:body r)))
          (is (= 10 (count (:body r))))
          (is (java.util.Arrays/equals (byte-array (map unchecked-byte (range 200 210)))
                                       (:body r)))
          (is (true? (:truncated? r)))
          (is (true? (get-in r [:hops 0 :truncated?])))))))

  (testing "per-call :as overrides client default in both directions"
    (with-client (assoc (base-opts) :as :bytes)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/ok") {:as :string})]
          (is (true? (:ok? r)) (pr-str r))
          (is (string? (:body r)))
          (is (= "hello" (:body r))))))
    (with-client (base-opts)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/binary") {:as :bytes})]
          (is (true? (:ok? r)) (pr-str r))
          (is (bytes? (:body r)))
          (is (java.util.Arrays/equals binary-bytes (:body r))))))))

(deftest content-types-allowlist-test
  (testing "matching media types are case-insensitive and ignore parameters"
    (with-client (assoc (base-opts) :content-types #{"text/html" "APPLICATION/JSON"})
      (fn [c]
        (let [r1 (ssrf/request c (url "a.test" "/typed-html"))]
          (is (true? (:ok? r1)) (pr-str r1))
          (is (= "html-body" (:body r1))))
        (let [r2 (ssrf/request c (url "a.test" "/typed-json"))]
          (is (true? (:ok? r2)) (pr-str r2))
          (is (= "{\"ok\":true}" (:body r2)))))))

  (testing "vector allowlist entries with mixed case and parameters are normalized"
    (with-client (assoc (base-opts) :content-types ["Text/HTML; charset=utf-8" " image/png "])
      (fn [c]
        (doseq [[path expected] [["/typed-html" "html-body"]
                                 ["/typed-png" "png-body"]]]
          (let [r (ssrf/request c (url "a.test" path))]
            (is (true? (:ok? r)) (pr-str [path r]))
            (is (= expected (:body r)))
            (is (false? (:truncated? r))))))))

  (testing "disallowed content type is rejected fail-closed without leaking connections"
    (with-client (assoc (base-opts) :content-types #{"application/json"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/typed-html"))]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/content-type-not-allowed (get-in r [:error :code])) (pr-str r))
          (is (= 1 (get-in r [:error :hop])) (pr-str r))
          (is (= (url "a.test" "/typed-html") (get-in r [:error :url])) (pr-str r))
          (is (= "a.test" (get-in r [:error :host])) (pr-str r))
          (is (string? (get-in r [:error :message])) (pr-str r))
          (is (= 1 (count (:hops r))) (pr-str r))
          (is (= (url "a.test" "/typed-html") (:final-url r)) (pr-str r))
          (is (pool-leased-zero? c) "rejected response must not leak its connection")
          (testing "follow-up request succeeds after rejection"
            (let [r2 (ssrf/request c (url "a.test" "/typed-json"))]
              (is (true? (:ok? r2)) (pr-str r2))
              (is (= "{\"ok\":true}" (:body r2)))))))))

  (testing "missing Content-Type is rejected when allowlist configured"
    (with-client (assoc (base-opts) :content-types #{"text/html"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/untyped"))]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/content-type-not-allowed (get-in r [:error :code])) (pr-str r))
          (is (nil? (get-in r [:error :content-type])))
          (is (pool-leased-zero? c) "rejected response must not leak its connection")))))

  (testing "per-call :content-types overrides the client allowlist"
    (with-client (assoc (base-opts) :content-types #{"application/json"})
      (fn [c]
        (let [allowed (ssrf/request c (url "a.test" "/typed-html")
                                    {:content-types #{"text/html"}})]
          (is (true? (:ok? allowed)) (pr-str allowed))
          (is (= "html-body" (:body allowed))))
        (let [rejected (ssrf/request c (url "a.test" "/typed-json")
                                     {:content-types #{"text/html"}})]
          (is (false? (:ok? rejected)) (pr-str rejected))
          (is (= :ssrf/content-type-not-allowed
                 (get-in rejected [:error :code])) (pr-str rejected))))))

  (testing "HEAD and resolve-redirects are unaffected by :content-types"
    (with-client (assoc (base-opts) :content-types #{"application/json"})
      (fn [c]
        (let [rh (ssrf/request c (url "a.test" "/typed-html") {:method :head})]
          (is (true? (:ok? rh)) (pr-str rh))
          (is (= "" (:body rh))))
        (let [rr (ssrf/resolve-redirects c (url "a.test" "/typed-html"))]
          (is (true? (:ok? rr)) (pr-str rr))
          (is (not (contains? rr :body))))))))

(deftest custom-executor-service-test
  (let [^ExecutorService es (Executors/newFixedThreadPool 1 (daemon-tf "caller-executor-"))
        resolver-threads (atom [])
        res-fn (fn [_host]
                 (swap! resolver-threads conj (.getName (Thread/currentThread)))
                 [(InetAddress/getByName "127.0.0.1")])
        c (ssrf/make-client {:allow-loopback? true
                             :resolver res-fn
                             :executor es
                             :hop-timeout-ms 1000
                             :budget-ms 4000})]
    (try
      (is (identical? es (:executor c)))
      (is (false? (:owns-executor? c)))
      (let [r (ssrf/request c (url "a.test" "/ok"))]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "hello" (:body r)))
        (is (seq @resolver-threads))
        (is (every? #(str/starts-with? % "caller-executor-") @resolver-threads)))
      (is (false? (.isShutdown es)))
      (is (true? (ssrf/close! c)))
      (is (false? (.isShutdown es)) "close! must not shut down a caller-owned ExecutorService")
      (is (true? (ssrf/close! c)))
      (finally
        (.shutdownNow es)))))

(deftest custom-plain-executor-test
  (let [^ExecutorService delegate (Executors/newSingleThreadExecutor (daemon-tf "plain-executor-"))
        calls (atom 0)
        executor (reify Executor
                   (execute [_ task]
                     (swap! calls inc)
                     (.execute ^Executor delegate task)))
        c (ssrf/make-client {:allow-loopback? true
                             :resolver resolver
                             :executor executor
                             :hop-timeout-ms 1000
                             :budget-ms 4000})]
    (try
      (is (identical? executor (:executor c)))
      (is (false? (:owns-executor? c)))
      (let [r (ssrf/request c (url "a.test" "/ok"))]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "hello" (:body r)))
        (is (pos? @calls)))
      (ssrf/close! c)
      (is (false? (.isShutdown delegate)) "close! must not shut down a caller-owned Executor")
      (finally
        (.shutdownNow delegate)))))

(deftest default-executor-lifecycle-test
  (let [c (ssrf/make-client (base-opts))
        ^ExecutorService ex (:executor c)]
    (try
      (is (instance? ExecutorService ex))
      (is (true? (:owns-executor? c)))
      (is (false? (.isShutdown ex)))
      (let [r (ssrf/request c (url "a.test" "/ok"))]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "hello" (:body r))))
      (is (false? (.isShutdown ex)))
      (is (true? (ssrf/close! c)))
      (is (true? (.isShutdown ex)))
      (is (true? (ssrf/close! c)))
      (is (true? (.isShutdown ex)))
      (finally
        (ssrf/close! c)))))

(deftest fallback-executor-test
  (let [make-fallback @#'client/new-fallback-executor
        ^ExecutorService ex (make-fallback)]
    (try
      (is (instance? ThreadPoolExecutor ex))
      (let [^FutureTask task (FutureTask. ^Callable
                                          (fn []
                                            [(.getName (Thread/currentThread))
                                             (.isDaemon (Thread/currentThread))]))]
        (.execute ex task)
        (let [[thread-name daemon?] (.get task 5 TimeUnit/SECONDS)]
          (is (str/starts-with? thread-name "clj-egress-worker-"))
          (is (true? daemon?))))
      (let [c (ssrf/make-client (assoc (base-opts) :executor ex))]
        (try
          (let [r (ssrf/request c (url "a.test" "/ok"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= "hello" (:body r))))
          (finally
            (ssrf/close! c))))
      (is (false? (.isShutdown ex)))
      (finally
        (.shutdownNow ex)
        (is (true? (.isShutdown ex)))))))

(deftest executor-budget-cancellation-test
  (let [^ExecutorService es (Executors/newFixedThreadPool 2 (daemon-tf "budget-executor-"))
        c (ssrf/make-client (assoc (base-opts)
                                   :executor es
                                   :hop-timeout-ms 3000
                                   :budget-ms 300))]
    (try
      (let [started (System/nanoTime)
            r (ssrf/request c (url "a.test" "/very-slow"))
            elapsed-ms (/ (- (System/nanoTime) started) 1e6)]
        (is (false? (:ok? r)) (pr-str r))
        (is (= :ssrf/budget-exhausted (get-in r [:error :code])) (pr-str r))
        (is (< elapsed-ms 3000)
            (str "budget should fire before the slow fixture, took " elapsed-ms "ms"))
        (is (pool-leased-zero? c))
        (let [r2 (ssrf/request c (url "a.test" "/ok") {:budget-ms 2000})]
          (is (true? (:ok? r2)) (pr-str r2))
          (is (= "hello" (:body r2)))))
      (is (false? (.isShutdown es)))
      (ssrf/close! c)
      (is (false? (.isShutdown es)))
      (finally
        (.shutdownNow es)))))

(deftest invalid-executor-validation-test
  (testing "make-client rejects non-Executor :executor values"
    (doseq [bad [42 "executor" :executor {} (fn [_]) (atom nil)]]
      (let [e (try
                (ssrf/make-client {:executor bad})
                nil
                (catch clojure.lang.ExceptionInfo ex ex))]
        (is (instance? clojure.lang.ExceptionInfo e) (pr-str bad))
        (is (= :ssrf/invalid-option (:code (ex-data e))) (pr-str bad)))))

  (testing "per-call :executor is rejected as an instance-level option"
    (with-client (base-opts)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/ok")
                              {:executor (reify Executor
                                           (execute [_ task] (.run ^Runnable task)))})]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/invalid-option (get-in r [:error :code])) (pr-str r)))))))

(deftest idn-host-normalization-test
  (let [port @port-atom
        unicode-host-url (fn [path]
                           (str "http://bücher.example:" port path))
        seen (atom [])
        res-fn (fn [host]
                 (swap! seen conj host)
                 [(InetAddress/getByName "127.0.0.1")])]
    (testing "default rejects Unicode/IDN hosts"
      (with-client (base-opts)
        (fn [c]
          (doseq [u ["http://bücher.example/" "http://例え.テスト/" "http://münchen.de/ok"]]
            (let [r (ssrf/request c u)]
              (is (false? (:ok? r)) (pr-str [u r]))
              (is (= :ssrf/invalid-url (get-in r [:error :code]))
                  (pr-str [u r])))))))

    (testing "with :idn? true the Unicode host is normalized before DNS, Host and metadata"
      (reset! seen [])
      (with-client (assoc (base-opts) :resolver res-fn :idn? true)
        (fn [c]
          (let [r (ssrf/request c (unicode-host-url "/echo-host"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= ["xn--bcher-kva.example"] @seen))
            (is (= (str "host=xn--bcher-kva.example:" port) (:body r)))
            (is (= (str "http://xn--bcher-kva.example:" port "/echo-host")
                   (:final-url r)))
            (is (= (str "http://xn--bcher-kva.example:" port "/echo-host")
                   (get-in r [:hops 0 :url])))))))

    (testing "IDN-normalized host still enforces DNS pinning blocklist"
      (doseq [addr ["127.0.0.1" "10.0.0.1" "169.254.169.254"]]
        (let [seen-addr (atom [])
              res-fn-addr (fn [host]
                            (swap! seen-addr conj host)
                            [(InetAddress/getByName addr)])
              c (ssrf/make-client {:resolver res-fn-addr
                                   :idn? true
                                   :hop-timeout-ms 1000
                                   :budget-ms 4000})]
          (try
            (let [r (ssrf/request c (unicode-host-url "/ok"))]
              (is (false? (:ok? r)) (pr-str [addr r]))
              (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str [addr r]))
              (is (= ["xn--bcher-kva.example"] @seen-addr) (pr-str [addr @seen-addr])))
            (finally
              (ssrf/close! c))))))

    (testing "malformed or disallowed IDN labels fail closed without throwing"
      (with-client (assoc (base-opts) :idn? true)
        (fn [c]
          (doseq [u ["http://💩.example/"
                     "http://exa mple.example/"
                     "http://foo_bar.example/"
                     "http://a..b/"
                     "http://xn--/"
                     "http://-bad.example/"
                     "http://bücher..example/"
                     "http://例え..テスト/"
                     "http://.example/"]]
            (let [r (ssrf/request c u)]
              (is (false? (:ok? r)) (pr-str [u r]))
              (is (contains? #{:ssrf/invalid-url :ssrf/invalid-host}
                             (get-in r [:error :code]))
                  (pr-str [u r])))))))

    (testing "per-call :idn? and :allow-idn? overrides work"
      (let [u (unicode-host-url "/ok")]
        (with-client (assoc (base-opts) :resolver res-fn)
          (fn [c]
            (is (false? (:ok? (ssrf/request c u))))
            (let [r1 (ssrf/request c u {:idn? true})]
              (is (true? (:ok? r1)) (pr-str r1))
              (is (= "hello" (:body r1))))
            (let [r2 (ssrf/request c u {:allow-idn? true})]
              (is (true? (:ok? r2)) (pr-str r2))
              (is (= "hello" (:body r2))))))
        (with-client (assoc (base-opts) :resolver res-fn :idn? true)
          (fn [c]
            (let [r1 (ssrf/request c u {:idn? false})]
              (is (false? (:ok? r1)) (pr-str r1))
              (is (= :ssrf/invalid-url (get-in r1 [:error :code])) (pr-str r1)))
            (let [r2 (ssrf/request c u {:allow-idn? false})]
              (is (false? (:ok? r2)) (pr-str r2))
              (is (= :ssrf/invalid-url (get-in r2 [:error :code])) (pr-str r2)))))))))

(deftest idn-redirect-normalization-test
  (let [base (:url (qurl/parse-url (str "http://a.test:" @port-atom "/start")))]
    (testing "Unicode redirect Location hosts normalize to punycode"
      (doseq [loc [(str "http://bücher.example:" @port-atom "/echo-host")
                   (str "//bücher.example:" @port-atom "/echo-host")]]
        (let [r (@#'client/resolve-location-with-idn base loc true)]
          (is (true? (:ok? r)) (pr-str [loc r]))
          (is (= "xn--bcher-kva.example" (get-in r [:url :host]))
              (pr-str [loc r]))
          (is (= (str "http://xn--bcher-kva.example:" @port-atom "/echo-host")
                 (get-in r [:url :href])) (pr-str [loc r])))))
    (testing "Unicode redirect Location hosts remain rejected when IDN is disabled"
      (let [r (@#'client/resolve-location-with-idn base "http://bücher.example/x" false)]
        (is (false? (:ok? r)) (pr-str r))
        (is (= :ssrf/bad-redirect (get-in r [:error :code])) (pr-str r))))))

(deftest idn-dot-and-separator-edge-cases-test
  (let [port @port-atom
        res-fn (fn [_] [(InetAddress/getByName "127.0.0.1")])]
    (testing "IDN mode rejects dot/separator edge cases in initial URLs"
      (with-client (assoc (base-opts) :idn? true :resolver res-fn)
        (fn [c]
          (doseq [u ["http://.example/"
                     "http://example./"
                     "http://example..com/"
                     "http://foo..bar/"
                     "http://bücher.example./"
                     "http://.bücher.example/"
                     "http://bücher。example/"
                     "http://bücher．example/"
                     "http://bücher｡example/"
                     "http://foo..bücher.example/"]]
            (let [r (ssrf/request c u)]
              (is (false? (:ok? r)) (pr-str [u r]))
              (is (= :ssrf/invalid-host (get-in r [:error :code]))
                  (pr-str [u r])))))))

    (testing "non-IDN mode rejects ASCII dot edge cases and raw Unicode as before"
      (with-client (base-opts)
        (fn [c]
          (doseq [u ["http://.example/"
                     "http://example./"
                     "http://example..com/"
                     "http://foo..bar/"
                     "http://127.0.0.1./"]]
            (let [r (ssrf/request c u)]
              (is (false? (:ok? r)) (pr-str [u r]))
              (is (= :ssrf/invalid-host (get-in r [:error :code]))
                  (pr-str [u r]))))
          (doseq [u ["http://bücher。example/"
                     "http://bücher．example/"
                     "http://bücher｡example/"]]
            (let [r (ssrf/request c u)]
              (is (false? (:ok? r)) (pr-str [u r]))
              (is (= :ssrf/invalid-url (get-in r [:error :code]))
                  (pr-str [u r])))))))

    (testing "malformed redirect Locations reject cleanly without throwing"
      (with-client (assoc (base-opts) :idn? true :resolver res-fn)
        (fn [c]
          (doseq [path ["/redir-trailing-dot"
                        "/redir-double-dot"
                        "/redir-idn-trailing-dot"]]
            (let [r (ssrf/request c (url "a.test" path))]
              (is (false? (:ok? r)) (pr-str [path r]))
              (is (= :ssrf/invalid-host (get-in r [:error :code]))
                  (pr-str [path r]))
              (is (= 1 (count (:hops r))) (pr-str [path r]))))))
      (let [base (:url (qurl/parse-url (str "http://a.test:" port "/start")))]
        (doseq [loc ["http://.example/"
                     "http://foo..bar/"
                     "http://example./"
                     "http://bücher.example./"
                     "http://bücher。example/"
                     "http://bücher．example/"
                     "http://bücher｡example/"]]
          (let [r (@#'client/resolve-location-with-idn base loc true)]
            (is (false? (:ok? r)) (pr-str [loc r]))
            (is (= :ssrf/invalid-host (get-in r [:error :code]))
                (pr-str [loc r]))))))))

(deftest idn-origin-comparison-redirect-test
  (let [port @port-atom
        resolver-calls (atom [])
        res-fn (fn [host]
                 (swap! resolver-calls conj host)
                 [(InetAddress/getByName "127.0.0.1")])
        opts (assoc (base-opts)
                    :resolver res-fn
                    :idn? true
                    :headers {"Authorization" "Bearer secret"
                              "Cookie" "session=secret"})]
    (testing "Unicode to punycode redirect is same-origin and preserves sensitive headers"
      (reset! resolver-calls [])
      (with-client opts
        (fn [c]
          (let [r (ssrf/request c (str "http://bücher.example:" port "/idn-redir-to-punycode"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= "auth=Bearer secret" (:body r)))
            (is (= (str "http://xn--bcher-kva.example:" port "/echo-auth")
                   (:final-url r)))
            (is (= 2 (count (:hops r))))
            (is (= (str "http://xn--bcher-kva.example:" port "/idn-redir-to-punycode")
                   (get-in r [:hops 0 :url])))
            (is (= ["xn--bcher-kva.example"] (distinct @resolver-calls)))))))

    (testing "punycode to Unicode redirect is same-origin and preserves sensitive headers"
      (reset! resolver-calls [])
      (with-client opts
        (fn [c]
          (let [r (ssrf/request c (str "http://xn--bcher-kva.example:" port "/idn-redir-to-unicode"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= "auth=Bearer secret" (:body r)))
            (is (= (str "http://xn--bcher-kva.example:" port "/echo-auth")
                   (:final-url r)))
            (is (= ["xn--bcher-kva.example"] (distinct @resolver-calls)))))))

    (testing "mixed-case Unicode/punycode equivalents compare as same origin"
      (reset! resolver-calls [])
      (with-client opts
        (fn [c]
          (let [r (ssrf/request c (str "http://BÜCHER.EXAMPLE:" port "/idn-redir-to-punycode"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= "auth=Bearer secret" (:body r)))
            (is (= (str "http://xn--bcher-kva.example:" port "/echo-auth")
                   (:final-url r)))))))

    (testing "cross-origin IDN redirect strips sensitive headers"
      (reset! resolver-calls [])
      (with-client opts
        (fn [c]
          (let [r (ssrf/request c (str "http://bücher.example:" port "/idn-redir-cross"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= "auth=none" (:body r)))
            (is (= (str "http://xn--mnchen-3ya.example:" port "/echo-auth")
                   (:final-url r)))))))))

(deftest host-policy-hooks-test
  (let [port @port-atom
        res-fn (fn [_] [(InetAddress/getByName "127.0.0.1")])
        base (assoc (base-opts) :resolver res-fn)]
    (testing "allowed-hosts matches exact and subdomain suffixes"
      (with-client (assoc base :allowed-hosts #{"a.test"})
        (fn [c]
          (let [r1 (ssrf/request c (url "a.test" "/ok"))]
            (is (true? (:ok? r1)) (pr-str r1))
            (is (= "hello" (:body r1))))
          (let [r2 (ssrf/request c (str "http://sub.a.test:" port "/ok"))]
            (is (true? (:ok? r2)) (pr-str r2))
            (is (= "hello" (:body r2))))
          (let [r3 (ssrf/request c (str "http://nota.test:" port "/ok"))]
            (is (false? (:ok? r3)) (pr-str r3))
            (is (= :ssrf/blocked-host (get-in r3 [:error :code])) (pr-str r3))
            (is (= 1 (get-in r3 [:error :hop])) (pr-str r3))
            (is (= "nota.test" (get-in r3 [:error :host])) (pr-str r3))
            (is (= 1 (count (:hops r3))) (pr-str r3))
            (is (true? (get-in r3 [:hops 0 :blocked])))))))

    (testing "blocked-hosts matches exact and suffix and wins over allowed-hosts"
      (with-client (assoc base
                          :allowed-hosts #{"example.test"}
                          :blocked-hosts #{"blocked.example.test"})
        (fn [c]
          (let [r1 (ssrf/request c (str "http://sub.blocked.example.test:" port "/ok"))]
            (is (false? (:ok? r1)) (pr-str r1))
            (is (= :ssrf/blocked-host (get-in r1 [:error :code])) (pr-str r1)))
          (let [r2 (ssrf/request c (str "http://example.test:" port "/ok"))]
            (is (true? (:ok? r2)) (pr-str r2))))))

    (testing "host policy entries normalize IDN Unicode to punycode"
      (with-client (assoc base :allowed-hosts #{"bücher.example"})
        (fn [c]
          (let [r (ssrf/request c (str "http://xn--bcher-kva.example:" port "/ok"))]
            (is (true? (:ok? r)) (pr-str r)))))
      (with-client (assoc base :blocked-hosts #{"bücher.example"})
        (fn [c]
          (let [r (ssrf/request c (str "http://bücher.example:" port "/ok") {:idn? true})]
            (is (false? (:ok? r)) (pr-str r))
            (is (= :ssrf/blocked-host (get-in r [:error :code])) (pr-str r))))))

    (testing "host policy is re-checked on redirect targets"
      (with-client (assoc base
                          :allowed-hosts #{"a.test"}
                          :headers {"Authorization" "Bearer secret"})
        (fn [c]
          (let [r (ssrf/request c (url "a.test" "/redir-cross"))]
            (is (false? (:ok? r)) (pr-str r))
            (is (= :ssrf/blocked-host (get-in r [:error :code])) (pr-str r))
            (is (= "b.test" (get-in r [:error :host])) (pr-str r))))))))

(deftest cidr-policy-hooks-test
  (let [port @port-atom
        res-fn (fn [_] [(InetAddress/getByName "127.0.0.1")])]
    (testing "allowed-cidrs can explicitly permit otherwise blocked loopback"
      (let [c (ssrf/make-client {:resolver res-fn
                                 :allow-loopback? false
                                 :allowed-cidrs ["127.0.0.0/8"]
                                 :hop-timeout-ms 1000
                                 :budget-ms 4000})]
        (try
          (let [r (ssrf/request c (str "http://a.test:" port "/ok"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= "hello" (:body r))))
          (finally
            (ssrf/close! c)))))

    (testing "non-empty allowed-cidrs restricts other addresses"
      (with-client (assoc (base-opts) :resolver res-fn :allowed-cidrs ["192.0.2.10/32"])
        (fn [c]
          (let [r (ssrf/request c (str "http://a.test:" port "/ok"))]
            (is (false? (:ok? r)) (pr-str r))
            (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))))))

    (testing "blocked-cidrs wins over allowlist and allow-loopback?"
      (with-client (assoc (base-opts)
                          :resolver res-fn
                          :allowed-cidrs ["127.0.0.0/8"]
                          :blocked-cidrs ["127.0.0.1/32"])
        (fn [c]
          (let [r (ssrf/request c (str "http://a.test:" port "/ok"))]
            (is (false? (:ok? r)) (pr-str r))
            (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))))))

    (testing "blocked-cidrs rejects public IP literals before connecting"
      (with-client (assoc (base-opts) :blocked-cidrs ["93.184.216.0/24"])
        (fn [c]
          (let [r (ssrf/request c (str "http://93.184.216.34:" port "/ok"))]
            (is (false? (:ok? r)) (pr-str r))
            (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
            (is (= 1 (count (:hops r))) (pr-str r))))))

    (testing "CIDR policy is evaluated on redirect targets"
      (with-client (assoc (base-opts)
                          :resolver res-fn
                          :allowed-cidrs ["127.0.0.0/8"]
                          :blocked-cidrs ["10.0.0.0/8"])
        (fn [c]
          (let [r (ssrf/request c (url "a.test" "/redir-protocol-relative-private"))]
            (is (false? (:ok? r)) (pr-str r))
            (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))))))

    (testing "allowed-cidrs explicitly permits transition mechanisms normally blocked"
      (let [blocked? @#'client/address-blocked?
            addr (InetAddress/getByName "2002:7f00:1::")
            cidr (ip/parse-cidr "2002::/16")]
        (is (true? (blocked? addr {})))
        (is (false? (blocked? addr {:allowed-cidrs [cidr]})))
        (is (true? (blocked? addr {:allowed-cidrs [cidr]
                                   :blocked-cidrs [cidr]})))))))

(deftest policy-hook-validation-test
  (doseq [opts [{:allowed-hosts "a.test"}
                {:allowed-hosts [""]}
                {:allowed-hosts [123]}
                {:allowed-hosts ["bad host"]}
                {:blocked-hosts ["a..b"]}
                {:allowed-cidrs "10.0.0.0/8"}
                {:allowed-cidrs [""]}
                {:allowed-cidrs ["999.1.1.1/24"]}
                {:allowed-cidrs ["10.0.0.0/33"]}
                {:blocked-cidrs ["2001:db8::/129"]}
                {:blocked-cidrs ["2001:db8::%eth0/64"]}
                {:allowed-hosts #{"a.test"} :allow-hosts #{"b.test"}}]]
    (let [e (try
              (ssrf/make-client opts)
              nil
              (catch clojure.lang.ExceptionInfo ex ex))]
      (is (instance? clojure.lang.ExceptionInfo e) (pr-str opts))
      (is (= :ssrf/invalid-option (:code (ex-data e))) (pr-str [opts (ex-data e)]))))

  (with-client (base-opts)
    (fn [c]
      (doseq [opts [{:allowed-hosts #{"a.test"}}
                    {:blocked-hosts #{"evil.test"}}
                    {:allowed-cidrs ["127.0.0.1/32"]}
                    {:blocked-cidrs ["10.0.0.0/8"]}
                    {:allow-hosts #{"a.test"}}]]
        (let [r (ssrf/request c (url "a.test" "/ok") opts)]
          (is (false? (:ok? r)) (pr-str opts))
          (is (= :ssrf/invalid-option (get-in r [:error :code]))
              (pr-str [opts r])))))))

(deftest redirect-location-edge-cases-test
  (testing "empty and whitespace-only Location headers fail closed as bad-redirect"
    (with-client (base-opts)
      (fn [c]
        (doseq [path ["/redir-empty-location" "/redir-whitespace-location"]]
          (let [r (ssrf/request c (url "a.test" path))]
            (is (false? (:ok? r)) (pr-str [path r]))
            (is (= :ssrf/bad-redirect (get-in r [:error :code])) (pr-str [path r]))
            (is (= 1 (get-in r [:error :hop])) (pr-str [path r])))))))

  (testing "protocol-relative Location resolves and preserves or strips headers by origin"
    (with-client (assoc (base-opts) :headers {"Authorization" "Bearer secret"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/redir-protocol-relative"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "auth=none" (:body r)))
          (is (= (url "b.test" "/echo-auth") (:final-url r)))
          (is (= 2 (count (:hops r))))
          (is (= [302 200] (mapv :status (:hops r)))))
        (let [r (ssrf/request c (url "a.test" "/redir-protocol-relative-same"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "auth=Bearer secret" (:body r)))
          (is (= (url "a.test" "/echo-auth") (:final-url r))))
        (let [r (ssrf/request c (url "a.test" "/redir-protocol-relative-private"))]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))))))

  (testing "protocol-relative Location runs through host policy"
    (with-client (assoc (base-opts) :allowed-hosts #{"a.test"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/redir-protocol-relative"))]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/blocked-host (get-in r [:error :code])) (pr-str r))))))

  (testing "redirect method transitions stay deterministic for all status codes"
    (with-client (base-opts)
      (fn [c]
        (doseq [status [301 302 303 307 308]]
          (let [rg (ssrf/request c (url "a.test" (str "/redir-status/" status)))]
            (is (true? (:ok? rg)) (pr-str rg))
            (is (= ["GET" "GET"] (mapv :method (:hops rg)))))
          (let [rh (ssrf/request c (url "a.test" (str "/redir-status/" status)) {:method :head})]
            (is (true? (:ok? rh)) (pr-str rh))
            (is (= ["HEAD" "HEAD"] (mapv :method (:hops rh))))))))))

(deftest idn-label-hardening-test
  (let [port @port-atom
        res-fn (fn [_] [(InetAddress/getByName "127.0.0.1")])
        unicode-host-url (fn [host path]
                           (str "http://" host ":" port path))]
    (testing "IDN mode rejects leading/trailing hyphens and non-xn-- double hyphens"
      (with-client (assoc (base-opts) :idn? true :resolver res-fn)
        (fn [c]
          (doseq [u ["http://-bücher.example/"
                     "http://bücher-.example/"
                     "http://-xn--bcher-kva.example/"
                     "http://xn--bcher-kva-.example/"
                     "http://ab--cd.example/"
                     "http://ab--cd.bücher.example/"
                     "http://xn--a.example/"
                     "http://xn--0.example/"]]
            (let [r (ssrf/request c u)]
              (is (false? (:ok? r)) (pr-str [u r]))
              (is (= :ssrf/invalid-host (get-in r [:error :code]))
                  (pr-str [u r])))))))

    (testing "default mode rejects ASCII hyphen/--/invalid-punycode hosts and raw Unicode"
      (with-client (base-opts)
        (fn [c]
          (doseq [u ["http://-example.test/"
                     "http://example-.test/"
                     "http://-xn--bcher-kva.test/"
                     "http://xn--bcher-kva-.test/"
                     "http://ab--cd.example/"
                     "http://xn--a.example/"]]
            (let [r (ssrf/request c u)]
              (is (false? (:ok? r)) (pr-str [u r]))
              (is (= :ssrf/invalid-host (get-in r [:error :code]))
                  (pr-str [u r]))))
          (doseq [u ["http://-bücher.example/" "http://bücher-.example/"]]
            (let [r (ssrf/request c u)]
              (is (false? (:ok? r)) (pr-str [u r]))
              (is (= :ssrf/invalid-url (get-in r [:error :code]))
                  (pr-str [u r])))))))

    (testing "valid IDN and punycode hosts continue to work"
      (with-client (assoc (base-opts) :idn? true :resolver res-fn)
        (fn [c]
          (let [r1 (ssrf/request c (unicode-host-url "bücher.example" "/ok"))]
            (is (true? (:ok? r1)) (pr-str r1))
            (is (= "hello" (:body r1))))
          (let [r2 (ssrf/request c (unicode-host-url "xn--bcher-kva.example" "/ok"))]
            (is (true? (:ok? r2)) (pr-str r2))
            (is (= "hello" (:body r2))))))
      (with-client (assoc (base-opts) :resolver res-fn)
        (fn [c]
          (let [r (ssrf/request c (unicode-host-url "xn--bcher-kva.example" "/ok"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= "hello" (:body r)))))))

    (testing "malformed hyphen/punycode redirect Locations fail closed"
      (let [base (:url (qurl/parse-url (str "http://a.test:" port "/start")))]
        (doseq [loc ["http://-bücher.example/"
                     "http://bücher-.example/"
                     "http://-xn--bcher-kva.example/"
                     "http://ab--cd.example/"
                     "http://xn--a.example/"]]
          (let [r (@#'client/resolve-location-with-idn base loc true)]
            (is (false? (:ok? r)) (pr-str [loc r]))
            (is (= :ssrf/invalid-host (get-in r [:error :code]))
                (pr-str [loc r]))))))))

;; ---------------------------------------------------------------------------
;; Validation / redirect refusal
;; ---------------------------------------------------------------------------

(deftest url-validation-test
  (with-client (base-opts)
    (fn [c]
      (testing "embedded credentials are refused"
        (let [r (ssrf/request c "http://user:pass@a.test/")]
          (is (false? (:ok? r)))
          (is (= :ssrf/credentials-in-url (get-in r [:error :code])))))

      (testing "non-http(s) schemes are refused"
        (doseq [u ["ftp://a.test/" "file:///etc/passwd" "javascript:alert(1)" "gopher://a.test/"]]
          (let [r (ssrf/request c u)]
            (is (false? (:ok? r)) u)
            (is (= :ssrf/unsupported-scheme (get-in r [:error :code])) u))))

      (testing "invalid ports and hosts are refused"
        (is (= :ssrf/invalid-port (get-in (ssrf/request c "http://a.test:99999/") [:error :code])))
        (is (= :ssrf/invalid-port (get-in (ssrf/request c "http://a.test:abc/") [:error :code])))
        (is (= :ssrf/invalid-host (get-in (ssrf/request c "http:///path") [:error :code]))))

      (testing "malformed input never throws"
        (doseq [v [nil 123 "" "not a url" "http://a.test/\u0000"]]
          (let [r (ssrf/request c v)]
            (is (false? (:ok? r)))
            (is (contains? #{:ssrf/invalid-url :ssrf/invalid-host :ssrf/unsupported-scheme}
                           (get-in r [:error :code])))))))))

(deftest redirect-safety-test
  (with-client (base-opts)
    (fn [c]
      (testing "redirect to javascript: is refused"
        (let [r (ssrf/request c (url "a.test" "/redir-js"))]
          (is (false? (:ok? r)))
          (is (= :ssrf/unsupported-scheme (get-in r [:error :code])))
          (is (= 1 (count (:hops r))))
          (is (= 2 (get-in r [:error :hop])))))

      (testing "redirect to ftp: is refused"
        (let [r (ssrf/request c (url "a.test" "/redir-ftp"))]
          (is (false? (:ok? r)))
          (is (= :ssrf/unsupported-scheme (get-in r [:error :code])))))

      (testing "redirect loop is detected"
        (let [r (ssrf/request c (url "a.test" "/loop"))]
          (is (false? (:ok? r)))
          (is (= :ssrf/redirect-loop (get-in r [:error :code])))
          (is (= 1 (count (:hops r))))))

      (testing "a 302 without Location is a final response"
        (let [r (ssrf/request c (url "a.test" "/no-location"))]
          (is (true? (:ok? r)))
          (is (= 302 (:status r)))
          (is (= 1 (count (:hops r)))))))))

(deftest resolve-redirects-test
  (with-client (base-opts)
    (fn [c]
      (testing "HEAD is used and no body is returned"
        (let [r (ssrf/resolve-redirects c (url "a.test" "/ok"))]
          (is (true? (:ok? r)))
          (is (= 200 (:status r)))
          (is (= "HEAD" (get-in r [:hops 0 :method])))
          (is (not (contains? r :body)))))

      (testing "405 on HEAD falls back to GET"
        (let [r (ssrf/resolve-redirects c (url "a.test" "/head-405"))]
          (is (true? (:ok? r)))
          (is (= 200 (:status r)))
          (is (= "GET" (get-in r [:hops 0 :method])))
          (is (not (contains? r :body)))))

      (testing "redirects are followed with HEAD"
        (let [r (ssrf/resolve-redirects c (url "a.test" "/r1"))]
          (is (true? (:ok? r)))
          (is (= 200 (:status r)))
          (is (= (url "a.test" "/ok") (:final-url r)))
          (is (= 3 (count (:hops r)))))))))

(deftest resolve-redirects-preserves-head-after-fallback-test
  (with-client (base-opts)
    (fn [c]
      (doseq [status [405 501]]
        (testing (str "hop 2 uses HEAD after hop 1 " status " fallback and redirect")
          (let [r (ssrf/resolve-redirects c (url "a.test" (str "/head-redirect/" status)))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= 200 (:status r)))
            (is (= 2 (count (:hops r))))
            (is (= [302 200] (mapv :status (:hops r))))
            (is (= ["GET" "HEAD"] (mapv :method (:hops r))))
            (is (= (url "a.test" "/head-required") (:final-url r)))
            (is (not (contains? r :body)))))))))

(deftest connection-failure-is-total-test
  (with-client (assoc (base-opts) :budget-ms 2000 :hop-timeout-ms 500)
    (fn [c]
      (let [r (ssrf/request c "http://a.test:1/")]
        (is (false? (:ok? r)))
        (is (contains? #{:ssrf/connection-failed :ssrf/timeout} (get-in r [:error :code])))
        (is (string? (get-in r [:error :message])))))))

;; ---------------------------------------------------------------------------
;; Pass 2 hardening: totality, per-call opts, header/method hygiene, deadlines
;; ---------------------------------------------------------------------------

(deftest closed-client-is-total-test
  (let [c (ssrf/make-client (base-opts))]
    (try
      (ssrf/close! c)
      (is (true? (ssrf/close! c)) "close! is idempotent")
      (testing "request after close! returns structured :ssrf/client-closed"
        (let [r (ssrf/request c (url "a.test" "/ok"))]
          (is (false? (:ok? r)))
          (is (= :ssrf/client-closed (get-in r [:error :code])))))
      (testing "resolve-redirects after close! is total"
        (let [r (ssrf/resolve-redirects c (url "a.test" "/ok"))]
          (is (false? (:ok? r)))
          (is (= :ssrf/client-closed (get-in r [:error :code])))))
      (finally
        (ssrf/close! c)))))

(deftest concurrent-close-is-total-test
  (let [c (ssrf/make-client (base-opts))
        u (url "a.test" "/slow")
        futs (doall (mapv (fn [_]
                            (future (ssrf/request c u {:budget-ms 400 :hop-timeout-ms 400})))
                          (range 8)))]
    (Thread/sleep 40)
    (ssrf/close! c)
    (doseq [f futs]
      (let [r (deref f 4000 ::timeout)]
        (is (map? r) (pr-str r))
        (is (false? (:ok? r)) (pr-str r))
        (is (contains? #{:ssrf/client-closed :ssrf/connection-failed
                         :ssrf/budget-exhausted :ssrf/timeout}
                       (get-in r [:error :code]))
            (pr-str r))))))

(deftest invalid-options-headers-and-methods-test
  (with-client (base-opts)
    (fn [c]
      (testing "malformed option types/values return :ssrf/invalid-option"
        (doseq [opts [{:budget-ms "100"} {:budget-ms 0} {:budget-ms -1}
                      {:hop-timeout-ms 0} {:hop-timeout-ms "x"}
                      {:body-timeout-ms 0} {:body-timeout-ms "x"}
                      {:min-body-bytes-per-sec 0} {:min-body-bytes-per-sec -1}
                      {:min-body-bytes-per-sec "x"}
                      {:as :json} {:as "bytes"} {:as nil}
                      {:content-types #{}} {:content-types [""]}
                      {:content-types ["   "]} {:content-types [123]}
                      {:content-types "text/html"}
                      {:content-types {:text/html true}}
                      {:idn? "yes"} {:idn? 1}
                      {:allow-idn? "yes"}
                      {:idn? true :allow-idn? false}
                      {:max-redirects -1} {:max-redirects "x"}
                      {:max-response-bytes -1} {:max-response-bytes "x"}
                      {:follow-redirects? "yes"}
                      {:allow-loopback? false} {:allow-addresses ["127.0.0.1"]}
                      {:resolver (fn [_] [])} {:unknown-option 1}]]
          (let [r (ssrf/request c (url "a.test" "/ok") opts)]
            (is (false? (:ok? r)) (pr-str opts))
            (is (= :ssrf/invalid-option (get-in r [:error :code])) (pr-str [opts r])))))

      (testing "malformed headers return :ssrf/invalid-header"
        (doseq [h [{" Host" "evil.example"}
                   {" Authorization" "Bearer x"}
                   {"Host " "evil.example"}
                   {"X-Test" 123}
                   {1 "v"}
                   {"Bad Name" "x"}
                   {"X-Test" "a\rb"}
                   {"X-Test" "a\nb"}
                   {"X-Test" "a\u0000b"}
                   {"X-Test" "a\u0001b"}
                   {"X-Test" "a\u001fb"}
                   {"X-Test" "a\u007fb"}
                   {"X-Test\r\n" "v"}
                   "not-a-map"
                   5]]
          (let [r (ssrf/request c (url "a.test" "/ok") {:headers h})]
            (is (false? (:ok? r)) (pr-str h))
            (is (= :ssrf/invalid-header (get-in r [:error :code])) (pr-str [h r])))))

      (testing "valid keyword/string header names still work"
        (let [r (ssrf/request c (url "a.test" "/ok") {:headers {:X-Test "ok"}})]
          (is (true? (:ok? r)) (pr-str r))))

      (testing "methods outside GET/HEAD return :ssrf/invalid-method"
        (doseq [m [:post "DELETE" "" "BAD METHOD" 123]]
          (let [r (ssrf/request c (url "a.test" "/ok") {:method m})]
            (is (false? (:ok? r)) (pr-str m))
            (is (= :ssrf/invalid-method (get-in r [:error :code])) (pr-str [m r])))))

      (testing "GET/HEAD keywords and strings are accepted"
        (doseq [m [:get :head "GET" "HEAD"]]
          (let [r (ssrf/request c (url "a.test" "/ok") {:method m})]
            (is (true? (:ok? r)) (pr-str [m r])))))

    (testing "nil/malformed client returns structured errors, never throws"
      (doseq [bad [nil 42 {} {:client :x}]]
        (let [r (ssrf/request bad (url "a.test" "/ok"))]
          (is (false? (:ok? r)) (pr-str bad))
          (is (= :ssrf/invalid-client (get-in r [:error :code])) (pr-str [bad r])))))

    (testing "make-client rejects invalid construction args with ex-info"
      (doseq [opts [{:hop-timeout-ms 0} {:budget-ms -1} {:max-connections 0}
                    {:body-timeout-ms 0} {:min-body-bytes-per-sec 0}
                    {:as :xml} {:as "bytes"}
                    {:content-types #{}} {:content-types [""]}
                    {:content-types "text/html"}
                    {:idn? "yes"} {:allow-idn? 1}
                    {:idn? true :allow-idn? false}
                    {:user-agent 123} {:headers {" Host" "x"}}
                    {:headers {"X-Test" "a\r\nb"}}
                    {:headers {"X-Test" "a\u0000b"}}
                    {:resolver 42} {:resolver "not-a-fn"}
                    {:allow-addresses ["not-an-ip"]}]]
        (is (thrown? clojure.lang.ExceptionInfo (ssrf/make-client opts)) (pr-str opts)))))))

(deftest response-header-limit-test
  (with-client (base-opts)
    (fn [c]
      (testing "response exceeding Http1Config maxHeaderCount fails closed without throwing"
        (let [r (ssrf/request c (url "a.test" "/many-headers"))]
          (is (map? r) (pr-str r))
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/connection-failed (get-in r [:error :code])) (pr-str r))
          (is (re-find #"(?i)header count" (get-in r [:error :message])) (pr-str r))
          (is (= 1 (get-in r [:error :hop])) (pr-str r))))
      (testing "response exceeding Http1Config maxLineLength fails closed without throwing"
        (let [r (ssrf/request c (url "a.test" "/long-header"))]
          (is (map? r) (pr-str r))
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/connection-failed (get-in r [:error :code])) (pr-str r))
          (is (re-find #"(?i)line length" (get-in r [:error :message])) (pr-str r))))
      (testing "header-limit violations are also structured for resolve-redirects"
        (let [r (ssrf/resolve-redirects c (url "a.test" "/many-headers"))]
          (is (map? r) (pr-str r))
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/connection-failed (get-in r [:error :code])) (pr-str r)))))))

(deftest forbidden-request-headers-test
  (with-client (base-opts)
    (fn [c]
      (testing "caller framing/routing headers are rejected case-insensitively with :ssrf/invalid-header"
        (doseq [h [{"Host" "evil.example"}
                   {"HOST" "evil.example"}
                   {"hOsT" "evil.example"}
                   {"Connection" "keep-alive"}
                   {"connection" "close"}
                   {"Content-Length" "10"}
                   {"content-length" "10"}
                   {"Transfer-Encoding" "chunked"}
                   {"TRANSFER-ENCODING" "chunked"}
                   {"TE" "trailers"}
                   {"te" "trailers"}
                   {"Accept-Encoding" "gzip"}
                   {"Upgrade" "websocket"}
                   {"Proxy-Connection" "keep-alive"}
                   {"Trailer" "X-Test"}
                   {:Host "evil.example"}]]
          (let [r (ssrf/request c (url "a.test" "/ok") {:headers h})]
            (is (false? (:ok? r)) (pr-str h))
            (is (= :ssrf/invalid-header (get-in r [:error :code])) (pr-str [h r]))
            (is (re-find #"(?i)managed by clj-egress" (get-in r [:error :message]))
                (pr-str [h r])))))
      (testing "ordinary caller headers are still accepted"
        (let [r (ssrf/request c (url "a.test" "/ok") {:headers {"X-Custom" "ok"}})]
          (is (true? (:ok? r)) (pr-str r))))))
  (testing "forbidden default headers are rejected at client construction"
    (doseq [h [{"Host" "evil.example"}
               {"Connection" "keep-alive"}
               {"Content-Length" "10"}
               {"TRANSFER-ENCODING" "chunked"}
               {"Te" "trailers"}]]
      (let [e (try (ssrf/make-client {:headers h})
                   nil
                   (catch clojure.lang.ExceptionInfo e e))]
        (is (some? e) (pr-str h))
        (is (= :ssrf/invalid-header (:code (ex-data e))) (pr-str [h (ex-data e)]))))))

(deftest initial-url-length-limit-test
  (with-client (base-opts)
    (fn [c]
      (testing "over-long initial URL fails closed with :ssrf/invalid-url"
        (let [too-long (str (url "a.test" "/")
                            (apply str (repeat qurl/max-url-length "a")))
              r (ssrf/request c too-long)]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/invalid-url (get-in r [:error :code])) (pr-str r))
          (is (re-find #"(?i)too long" (get-in r [:error :message])) (pr-str r))))
      (testing "length check runs before IDN normalization"
        (let [too-long (str "http://" (apply str (repeat 8200 "ü")) ".example/")
              r (ssrf/request c too-long {:idn? true})]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/invalid-url (get-in r [:error :code])) (pr-str r))
          (is (re-find #"(?i)too long" (get-in r [:error :message])) (pr-str r)))))))

(deftest saturated-budget-does-not-overflow-test
  (testing "Long/MAX_VALUE budget at client construction and per-call does not overflow"
    (with-client (assoc (base-opts) :budget-ms Long/MAX_VALUE :hop-timeout-ms 1000)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/ok") {:budget-ms Long/MAX_VALUE
                                                      :hop-timeout-ms 1000})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "hello" (:body r))))))))

(deftest per-call-options-are-honoured-test
  (testing "per-call :max-response-bytes truncates"
    (with-client (base-opts)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/big") {:max-response-bytes 10})]
          (is (true? (:ok? r)) (pr-str r))
          (is (true? (:truncated? r)))
          (is (= 10 (count (:body r))))))))
  (testing "per-call :max-response-bytes can raise the client cap"
    (with-client (assoc (base-opts) :max-response-bytes 10)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/big") {:max-response-bytes 1000})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 1000 (count (:body r))))
          (is (false? (:truncated? r)))))))
  (testing "per-call :hop-timeout-ms bounds a slow hop"
    (with-client (assoc (base-opts) :hop-timeout-ms 5000 :budget-ms 5000)
      (fn [c]
        (let [started (System/nanoTime)
              r (ssrf/request c (url "a.test" "/very-slow") {:hop-timeout-ms 200})
              elapsed-ms (/ (- (System/nanoTime) started) 1e6)]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/timeout (get-in r [:error :code])) (pr-str r))
          ;; 200 ms hop timeout vs 5000 ms budget and a 6000 ms fixture:
          ;; 4000 ms (20x the hop timeout) gives CI schedulers wide slack while
          ;; still proving the hop deadline fires before the overall budget.
          (is (< elapsed-ms 4000)
              (str "per-call hop timeout should fire before the budget/fixture, took " elapsed-ms "ms")))))))

(deftest query-only-location-redirect-test
  (with-client (base-opts)
    (fn [c]
      (let [r (ssrf/request c (url "a.test" "/query-only"))]
        (is (true? (:ok? r)) (pr-str r))
        (is (= 200 (:status r)))
        (is (= "query-ok" (:body r)))
        (is (= (str (url "a.test" "/query-only") "?changed=1") (:final-url r)))
        (is (= 2 (count (:hops r))))))))

(deftest fragment-only-location-redirect-test
  (with-client (base-opts)
    (fn [c]
      (let [r (ssrf/request c (url "a.test" "/fragment-only"))]
        (is (true? (:ok? r)) (pr-str r))
        (is (= 302 (:status r)))
        (is (= 1 (count (:hops r))))
        (is (= (url "a.test" "/fragment-only") (:final-url r)))
        (is (= "#section" (get-in r [:headers "location"])))))))

(deftest slowloris-header-drip-test
  ;; Bind explicitly to IPv4 loopback so the fixture address always matches
  ;; the http://127.0.0.1 URL used by the client on every JVM/host setup.
  (let [ss (java.net.ServerSocket. 0 1 (InetAddress/getByName "127.0.0.1"))
        port (.getLocalPort ss)
        stop (atom false)
        server-thread
        (future
          (try
            (let [sock (.accept ss)]
              (try
                (let [os (.getOutputStream sock)
                      header-bytes (.getBytes (str "HTTP/1.1 200 OK\r\nX-Drip: "
                                                   (apply str (repeat 2000 "a"))
                                                   "\r\n\r\n")
                                              "ISO-8859-1")]
                  (doseq [b header-bytes]
                    (when-not @stop
                      (.write os (int b))
                      (.flush os)
                      (Thread/sleep 20))))
                  (catch Exception _ nil)
              (finally
                (try (.close sock) (catch Exception _ nil)))))
            (catch Exception _ nil)))]
    (try
      (let [c (ssrf/make-client {:allow-loopback? true
                                 :hop-timeout-ms 300
                                 :budget-ms 5000})
            started (System/nanoTime)
            r (try (ssrf/request c (str "http://127.0.0.1:" port "/"))
                   (finally (ssrf/close! c)))
            elapsed-ms (/ (- (System/nanoTime) started) 1e6)]
        (is (false? (:ok? r)) (pr-str r))
        (is (= :ssrf/timeout (get-in r [:error :code])) (pr-str r))
        ;; 300 ms hop timeout vs 5000 ms budget and a ~40 s header drip:
        ;; 4000 ms (13x the hop timeout) tolerates loaded CI while still
        ;; proving the hop deadline fires before the overall budget.
        (is (< elapsed-ms 4000)
            (str "hop timeout should beat the 5000ms budget, took " elapsed-ms "ms")))
      (finally
        (reset! stop true)
        (try (.close ss) (catch Exception _ nil))
        (future-cancel server-thread)))))

(deftest concurrent-same-host-mixed-outcomes-test
  (let [tmp (java.net.ServerSocket. 0 1 (InetAddress/getByName "127.0.0.1"))
        closed-port (.getLocalPort tmp)]
    (.close tmp)
    (let [answer (atom 0)
          res-fn (fn [_]
                   (if (even? (swap! answer inc))
                     [(InetAddress/getByName "10.0.0.1")]
                     [(InetAddress/getByName "127.0.0.1")]))
          c (ssrf/make-client {:resolver res-fn
                               :allow-loopback? true
                               :budget-ms 2000
                               :hop-timeout-ms 500})
          u (str "http://same.test:" closed-port "/")]
      (try
        (dotimes [i 10]
          (let [f1 (future (ssrf/request c u))
                f2 (future (ssrf/request c u))
                r1 (deref f1 4000 ::timeout)
                r2 (deref f2 4000 ::timeout)
                codes (set (map #(get-in % [:error :code]) [r1 r2]))]
            (is (every? map? [r1 r2]) (str "iteration " i))
            (is (= #{:ssrf/blocked-ip :ssrf/connection-failed} codes)
                (pr-str [i r1 r2]))))
        (finally
          (ssrf/close! c))))))

(deftest resolver-validation-test
  (testing "reify IFn resolver is accepted and invoked"
    (let [calls (atom 0)
          res-fn (reify clojure.lang.IFn
                   (invoke [_ _host]
                     (swap! calls inc)
                     [(InetAddress/getByName "127.0.0.1")]))
          c (ssrf/make-client {:allow-loopback? true
                               :resolver res-fn
                               :budget-ms 2000
                               :hop-timeout-ms 1000})]
      (try
        (let [r (ssrf/request c (url "a.test" "/ok"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 1 @calls)))
        (finally (ssrf/close! c)))))
  (testing "Var resolver is accepted and invoked"
    (reset! var-resolver-calls 0)
    (let [c (ssrf/make-client {:allow-loopback? true
                               :resolver #'var-resolver
                               :budget-ms 2000
                               :hop-timeout-ms 1000})]
      (try
        (let [r (ssrf/request c (url "a.test" "/ok"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 1 @var-resolver-calls)))
        (finally (ssrf/close! c)))))
  (testing "non-callable resolver is rejected at construction"
    (is (thrown? clojure.lang.ExceptionInfo (ssrf/make-client {:resolver 42})))
    (is (thrown? clojure.lang.ExceptionInfo (ssrf/make-client {:resolver "not-a-fn"})))))

(deftest turkish-locale-client-headers-test
  (let [prev (Locale/getDefault)]
    (try
      (Locale/setDefault (Locale. "tr" "TR"))
      (testing "header names normalize with Locale/ROOT and same-origin auth is preserved"
        (with-client (assoc (base-opts) :headers {"AUTHORIZATION" "Bearer secret"})
          (fn [c]
            (let [r (ssrf/request c (url "a.test" "/echo-auth"))]
              (is (true? (:ok? r)) (pr-str r))
              (is (= "auth=Bearer secret" (:body r)))))))
      (testing "cross-origin stripping works under tr-TR"
        (with-client (assoc (base-opts) :headers {"AUTHORIZATION" "Bearer secret"})
          (fn [c]
            (let [r (ssrf/request c (url "a.test" "/redir-cross"))]
              (is (true? (:ok? r)) (pr-str r))
              (is (= "auth=none" (:body r)))))))
      (finally
        (Locale/setDefault prev)))))

;; ---------------------------------------------------------------------------
;; Pass 3: redirect/method integration and TLS/SNI coverage
;; ---------------------------------------------------------------------------

(deftest follow-redirects-false-test
  (with-client (base-opts)
    (fn [c]
      (let [r (ssrf/request c (url "a.test" "/r1") {:follow-redirects? false})]
        (is (true? (:ok? r)) (pr-str r))
        (is (= 302 (:status r)))
        (is (= 1 (count (:hops r))))
        (is (= (url "a.test" "/r1") (:final-url r)))
        (is (= "/r2" (get-in r [:headers "location"])))))))

(deftest redirect-method-transitions-test
  (with-client (base-opts)
    (fn [c]
      (doseq [status [301 302 303 307 308]]
        (testing (str "GET across " status)
          (let [r (ssrf/request c (url "a.test" (str "/redir-status/" status)))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= 2 (count (:hops r))))
            (is (= status (get-in r [:hops 0 :status])))
            (is (= "GET" (get-in r [:hops 1 :method])))
            (is (= "method=GET" (:body r)))))
        (testing (str "HEAD across " status)
          (let [r (ssrf/request c (url "a.test" (str "/redir-status/" status)) {:method :head})]
            (is (true? (:ok? r)) (pr-str r))
            (is (= 2 (count (:hops r))))
            (is (= status (get-in r [:hops 0 :status])))
            (is (= "HEAD" (get-in r [:hops 1 :method]))))))))
  (testing "next-method follows RFC redirect method semantics"
    (let [next-method @#'client/next-method]
      (is (= "GET" (next-method 301 "POST")))
      (is (= "GET" (next-method 302 "POST")))
      (is (= "GET" (next-method 303 "POST")))
      (is (= "POST" (next-method 307 "POST")))
      (is (= "POST" (next-method 308 "POST")))
      (is (= "HEAD" (next-method 303 "HEAD")))
      (is (= "HEAD" (next-method 307 "HEAD")))
      (is (= "GET" (next-method 307 "GET"))))))

(defn- run-keytool! [args]
  (let [keytool (str (System/getProperty "java.home") "/bin/keytool")
        pb (ProcessBuilder. ^java.util.List (vec (cons keytool args)))
        _ (.redirectErrorStream pb true)
        p (.start pb)
        out (slurp (.getInputStream p))
        code (.waitFor p)]
    (when-not (zero? code)
      (throw (ex-info "keytool failed" {:code code :output out :args args}))))
  true)

(defn- make-server-ssl-context [keystore password]
  (let [ks (KeyStore/getInstance "PKCS12")]
    (with-open [in (java.io.FileInputStream. keystore)]
      (.load ks in (char-array password)))
    (let [kmf (KeyManagerFactory/getInstance (KeyManagerFactory/getDefaultAlgorithm))
          _ (.init kmf ks (char-array password))
          server-ctx (SSLContext/getInstance "TLS")
          _ (.init server-ctx (.getKeyManagers kmf) nil nil)]
      server-ctx)))

(defn- with-system-props [props f]
  (let [old (into {} (map (fn [[k _]] [k (System/getProperty k)]) props))]
    (try
      (doseq [[k v] props] (System/setProperty k v))
      (f)
      (finally
        (doseq [[k v] old]
          (if v
            (System/setProperty k v)
            (System/clearProperty k)))))))

(deftest tls-sni-and-hostname-verification-test
  (let [ks-file (java.io.File/createTempFile "clj-egress-tls" ".p12")
        _ (.delete ks-file)
        password "changeit"
        sni (atom nil)]
    (try
      (run-keytool! ["-genkeypair" "-alias" "test" "-keyalg" "RSA" "-keysize" "2048"
                     "-validity" "2" "-dname" "CN=a.test" "-ext" "SAN=dns:a.test"
                     "-keystore" (.getAbsolutePath ks-file)
                     "-storetype" "PKCS12" "-storepass" password "-keypass" password
                     "-noprompt"])
      (let [server-ctx (make-server-ssl-context (.getAbsolutePath ks-file) password)
            srv (HttpsServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)]
        (.setHttpsConfigurator srv (HttpsConfigurator. server-ctx))
        (.createContext srv "/"
                        (reify HttpHandler
                          (handle [_ ex]
                            (let [s (.getSSLSession ^HttpsExchange ex)
                                  names (when (instance? ExtendedSSLSession s)
                                          (.getRequestedServerNames ^ExtendedSSLSession s))
                                  nm (when-let [n (first names)]
                                       (if (instance? SNIHostName n)
                                         (.getAsciiName ^SNIHostName n)
                                         (str n)))]
                              (reset! sni nm)
                              (ts/send-response ex 200 "tls-ok")))))
        (.start srv)
        (let [port (.getPort (.getAddress srv))
              resolver-fn (fn [h]
                            (case h
                              "a.test" [(InetAddress/getByName "127.0.0.1")]
                              "wrong.test" [(InetAddress/getByName "127.0.0.1")]
                              (throw (java.net.UnknownHostException. ^String h))))]
          (try
            (with-system-props {"javax.net.ssl.trustStore" (.getAbsolutePath ks-file)
                                "javax.net.ssl.trustStorePassword" password
                                "javax.net.ssl.trustStoreType" "PKCS12"}
              (fn []
                (let [c (ssrf/make-client {:allow-loopback? true
                                           :resolver resolver-fn
                                           :budget-ms 4000
                                           :hop-timeout-ms 2000})]
                  (try
                    (testing "TLS succeeds via pinned resolver and sends SNI a.test"
                      (let [r (ssrf/request c (str "https://a.test:" port "/ok"))]
                        (is (true? (:ok? r)) (pr-str r))
                        (is (= 200 (:status r)))
                        (is (= "tls-ok" (:body r)))
                        (is (= "a.test" @sni))
                        (is (= "127.0.0.1" (get-in r [:hops 0 :peer-ip])))))
                    (testing "certificate hostname verification rejects a wrong host"
                      (let [r (ssrf/request c (str "https://wrong.test:" port "/ok"))]
                        (is (false? (:ok? r)) (pr-str r))
                        (is (= :ssrf/connection-failed (get-in r [:error :code])) (pr-str r))))
                    (finally (ssrf/close! c))))))
            (finally
              (.stop srv 0)))))
      (finally
        (.delete ks-file)))))

;; ---------------------------------------------------------------------------
;; Pass 4: opt-in POST and request bodies (issue #6)
;; ---------------------------------------------------------------------------

(deftest post-method-opt-in-test
  (testing "defaults keep GET/HEAD only and 1 MiB request cap"
    (let [c (ssrf/make-client)]
      (try
        (is (= #{:get :head} (:allowed-methods (:opts c))))
        (is (= 1048576 (:max-request-bytes (:opts c))))
        (finally (ssrf/close! c)))))
  (with-client (base-opts)
    (fn [c]
      (testing "POST is rejected unless enabled"
        (doseq [opts [{:method :post}
                      {:method :post :body "x"}
                      {:method "POST"}]]
          (let [r (ssrf/request c (url "a.test" "/echo-request") opts)]
            (is (false? (:ok? r)) (pr-str opts))
            (is (= :ssrf/invalid-method (get-in r [:error :code])) (pr-str [opts r])))))))
  (with-client (post-opts)
    (fn [c]
      (testing "opt-in client accepts POST"
        (let [r (ssrf/request c (url "a.test" "/echo-request") {:method :post})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "POST" (get-in r [:hops 0 :method])) (pr-str r))))
      (testing "unsupported methods remain rejected"
        (let [r (ssrf/request c (url "a.test" "/ok") {:method :put})]
          (is (= :ssrf/invalid-method (get-in r [:error :code])) (pr-str r))))
      (testing ":allowed-methods cannot be overridden per call"
        (let [r (ssrf/request c (url "a.test" "/ok")
                              {:allowed-methods #{:get :head :post}})]
          (is (= :ssrf/invalid-option (get-in r [:error :code])) (pr-str r))))))
  (testing "make-client validates :allowed-methods"
    (doseq [bad [nil #{} #{:get :put} #{:post "get"} :post ["GET"] 42]]
      (is (thrown? clojure.lang.ExceptionInfo (ssrf/make-client {:allowed-methods bad}))
          (pr-str bad)))))

(deftest request-body-validation-test
  (with-client (assoc (post-opts) :max-request-bytes 16)
    (fn [c]
      (testing "only string and byte[] bodies are accepted"
        (doseq [b [(java.io.ByteArrayInputStream. (.getBytes "abc" StandardCharsets/UTF_8))
                   (java.nio.ByteBuffer/wrap (.getBytes "abc" StandardCharsets/UTF_8))
                   123 :x (fn [] "x") {:a 1}]]
          (let [r (ssrf/request c (url "a.test" "/echo-request") {:method :post :body b})]
            (is (false? (:ok? r)) (pr-str b))
            (is (= :ssrf/invalid-option (get-in r [:error :code])) (pr-str [b r])))))
      (testing "body on GET/HEAD is rejected"
        (doseq [m [:get :head]]
          (let [r (ssrf/request c (url "a.test" "/echo-request") {:method m :body "abc"})]
            (is (= :ssrf/invalid-option (get-in r [:error :code])) (pr-str [m r])))))
      (testing "body on resolve-redirects is rejected"
        (let [r (ssrf/resolve-redirects c (url "a.test" "/ok") {:body "abc"})]
          (is (= :ssrf/invalid-option (get-in r [:error :code])) (pr-str r))))
      (testing "per-call :max-request-bytes override"
        (let [ok (ssrf/request c (url "a.test" "/echo-request-meta")
                               {:method :post :body "12345678901234567"
                                :max-request-bytes 17})]
          (is (true? (:ok? ok)) (pr-str ok)))
        (let [too-big (ssrf/request c (url "a.test" "/echo-request-meta")
                                    {:method :post :body "123456789"
                                     :max-request-bytes 8})]
          (is (= :ssrf/request-body-too-large (get-in too-big [:error :code])) (pr-str too-big))
          (is (= 8 (get-in too-big [:error :limit])) (pr-str too-big))
          (is (= 9 (get-in too-big [:error :size])) (pr-str too-big))))))
  (testing "oversized bodies fail before any network/DNS work"
    (let [calls (atom 0)
          c (ssrf/make-client {:allow-loopback? true
                               :allowed-methods #{:get :head :post}
                               :max-request-bytes 8
                               :resolver (fn [_]
                                           (swap! calls inc)
                                           [(InetAddress/getByName "127.0.0.1")])})]
      (try
        (doseq [b ["123456789" (.getBytes "123456789" StandardCharsets/UTF_8)]]
          (let [r (ssrf/request c (url "a.test" "/echo-request") {:method :post :body b})]
            (is (false? (:ok? r)) (pr-str r))
            (is (= :ssrf/request-body-too-large (get-in r [:error :code])) (pr-str r))
            (is (= 8 (get-in r [:error :limit])) (pr-str r))
            (is (= 9 (get-in r [:error :size])) (pr-str r))
            (is (= [] (:hops r)) (pr-str r))))
        (is (zero? @calls) "oversized body must fail before resolver/network")
        (finally (ssrf/close! c)))))
  (testing "UTF-8 byte length is enforced for strings"
    (let [c (ssrf/make-client {:allow-loopback? true
                               :allowed-methods #{:get :head :post}
                               :max-request-bytes 2})]
      (try
        (let [r (ssrf/request c (url "a.test" "/echo-request") {:method :post :body "éé"})]
          (is (= :ssrf/request-body-too-large (get-in r [:error :code])) (pr-str r))
          (is (= 4 (get-in r [:error :size])) (pr-str r))
          (is (= 2 (get-in r [:error :limit])) (pr-str r)))
        (finally (ssrf/close! c)))))
  (testing "byte[] body is copied to an immutable snapshot"
    (let [^bytes raw (.getBytes "abc" StandardCharsets/UTF_8)
          res (#'client/normalize-request-body raw 10)]
      (is (true? (:ok? res)) (pr-str res))
      (aset-byte raw 0 (byte 0))
      (is (= "abc" (String. ^bytes (:value res) StandardCharsets/UTF_8)))))
  (testing ":body is rejected at make-client"
    (is (thrown? clojure.lang.ExceptionInfo (ssrf/make-client {:body "x"}))))
  (testing ":max-request-bytes validation"
    (doseq [bad [0 -1 "x" 1.5]]
      (is (thrown? clojure.lang.ExceptionInfo (ssrf/make-client {:max-request-bytes bad}))
          (pr-str bad)))))

(deftest post-request-body-round-trip-test
  (with-client (post-opts)
    (fn [c]
      (testing "UTF-8 string body round-trips with caller Content-Type"
        (let [body "héllo 🌍"
              expected-len (alength (.getBytes body StandardCharsets/UTF_8))
              r (ssrf/request c (url "a.test" "/echo-request-meta")
                              {:method :post :body body
                               :headers {"Content-Type" "application/json; charset=utf-8"}})
              m (parse-request-meta (:body r))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "POST" (get-in r [:hops 0 :method])) (pr-str r))
          (is (= "POST" (:method m)) (pr-str r))
          (is (= expected-len (:len m)) (pr-str r))
          (is (= (str expected-len) (:content-length m)) (pr-str r))
          (is (= "none" (:transfer-encoding m)) (pr-str r))
          (is (= "application/json; charset=utf-8" (:content-type m)) (pr-str r))
          (is (= body (:body m)) (pr-str r))))
      (testing "byte[] body round-trips exact binary bytes"
        (let [body (byte-array (map unchecked-byte [0 1 2 127 128 254 255 65 66 67]))
              r (ssrf/request c (url "a.test" "/echo-request")
                              {:method :post :body body :as :bytes})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "POST" (get-in r [:hops 0 :method])) (pr-str r))
          (is (= (seq body) (seq ^bytes (:body r))) (pr-str r))))
      (testing "POST without :body and empty string/byte[] are accepted"
        (doseq [opts [{} {:body ""} {:body (byte-array 0)}]]
          (let [r (ssrf/request c (url "a.test" "/echo-request-meta")
                                (merge {:method :post} opts))
                m (parse-request-meta (:body r))]
            (is (true? (:ok? r)) (pr-str [opts r]))
            (is (= "POST" (:method m)) (pr-str [opts r]))
            (is (= 0 (:len m)) (pr-str [opts r]))
            (is (= "" (:body m)) (pr-str [opts r])))))
      (testing "Expect header is forbidden"
        (let [r (ssrf/request c (url "a.test" "/echo-request-meta")
                              {:method :post :body "x"
                               :headers {"Expect" "100-continue"}})]
          (is (= :ssrf/invalid-header (get-in r [:error :code])) (pr-str r)))))))

(deftest post-redirect-body-policy-test
  (with-client (post-opts)
    (fn [c]
      (testing "same-origin 307/308 replay exact body with POST"
        (doseq [status [307 308]]
          (let [body "replay-me-é"
                r (ssrf/request c (url "a.test" (str "/redir-post/" status))
                                {:method :post :body body
                                 :headers {"Content-Type" "text/plain"}})
                m (parse-request-meta (:body r))]
            (is (true? (:ok? r)) (pr-str [status r]))
            (is (= 2 (count (:hops r))) (pr-str [status r]))
            (is (= ["POST" "POST"] (mapv :method (:hops r))) (pr-str [status r]))
            (is (= "POST" (:method m)) (pr-str [status r]))
            (is (= body (:body m)) (pr-str [status r]))
            (is (= "text/plain" (:content-type m)) (pr-str [status r]))
            (is (= (alength (.getBytes body StandardCharsets/UTF_8)) (:len m))
                (pr-str [status r])))))
      (testing "301/302/303 drop the body and transition to GET"
        (doseq [status [301 302 303]]
          (let [r (ssrf/request c (url "a.test" (str "/redir-post/" status))
                                {:method :post :body "drop-me"})
                m (parse-request-meta (:body r))]
            (is (true? (:ok? r)) (pr-str [status r]))
            (is (= 2 (count (:hops r))) (pr-str [status r]))
            (is (= ["POST" "GET"] (mapv :method (:hops r))) (pr-str [status r]))
            (is (= "GET" (:method m)) (pr-str [status r]))
            (is (= 0 (:len m)) (pr-str [status r]))
            (is (= "" (:body m)) (pr-str [status r])))))
      (testing "follow-redirects? false does not replay or follow"
        (let [r (ssrf/request c (url "a.test" "/redir-post/307")
                              {:method :post :body "once"
                               :follow-redirects? false})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 307 (:status r)) (pr-str r))
          (is (= 1 (count (:hops r))) (pr-str r))
          (is (= ["POST"] (mapv :method (:hops r))) (pr-str r))))
      (testing "cross-origin 307/308 with non-empty body fail closed before next hop"
        (doseq [path ["/redir-cross-307" "/redir-cross-308"]]
          (let [lookups (atom [])
                resolver-fn (fn [host]
                              (swap! lookups conj host)
                              (case host
                                "a.test" [(InetAddress/getByName "127.0.0.1")]
                                "b.test" [(InetAddress/getByName "127.0.0.1")]
                                (throw (java.net.UnknownHostException. ^String host))))
                c2 (ssrf/make-client (assoc (base-opts)
                                            :allowed-methods #{:get :head :post}
                                            :resolver resolver-fn))]
            (try
              (let [r (ssrf/request c2 (url "a.test" path)
                                    {:method :post :body "secret-payload"})]
                (is (false? (:ok? r)) (pr-str [path r]))
                (is (= :ssrf/redirect-body-refused (get-in r [:error :code]))
                    (pr-str [path r]))
                (is (= 2 (get-in r [:error :hop])) (pr-str [path r]))
                (is (= (str "http://b.test:" @port-atom "/echo-request")
                       (get-in r [:error :url]))
                    (pr-str [path r]))
                (is (= "b.test" (get-in r [:error :host])) (pr-str [path r]))
                (is (= 1 (count (:hops r))) (pr-str [path r]))
                (is (= ["a.test"] @lookups) (pr-str [path @lookups])))
              (finally (ssrf/close! c2))))))
      (testing "cross-origin 307 with empty body is allowed"
        (let [r (ssrf/request c (url "a.test" "/redir-cross-307")
                              {:method :post :body ""})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 2 (count (:hops r))) (pr-str r))
          (is (= ["POST" "POST"] (mapv :method (:hops r))) (pr-str r))
          (is (= "" (:body r)) (pr-str r)))))))

(deftest post-ssrf-regression-test
  (testing "POST body to a blocked literal is refused before connect"
    (reset! echo-request-hits 0)
    (let [c (ssrf/make-client {:allowed-methods #{:get :head :post}
                               :hop-timeout-ms 1000
                               :budget-ms 3000})]
      (try
        (let [r (ssrf/request c (str "http://127.0.0.1:" @port-atom "/echo-request")
                              {:method :post :body "secret"})]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
          (is (zero? @echo-request-hits) "body must not reach a blocked server"))
        (finally (ssrf/close! c)))))
  (testing "POST redirect to a private literal is blocked and body not delivered"
    (reset! echo-request-hits 0)
    (with-client (post-opts)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/redir-post-private")
                              {:method :post :body "secret"})]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
          (is (= 2 (count (:hops r))) (pr-str r))
          (is (= 303 (get-in r [:hops 0 :status])) (pr-str r))
          (is (true? (get-in r [:hops 1 :blocked])) (pr-str r))
          (is (zero? @echo-request-hits) "body must not reach a private target")))))
  (testing "DNS answer resolving to loopback is blocked before connect/send"
    (reset! echo-request-hits 0)
    (let [c (ssrf/make-client {:allowed-methods #{:get :head :post}
                               :resolver (fn [_] [(InetAddress/getByName "127.0.0.1")])
                               :hop-timeout-ms 1000
                               :budget-ms 3000})]
      (try
        (let [r (ssrf/request c (url "blocked.test" "/echo-request")
                              {:method :post :body "secret"})]
          (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
          (is (zero? @echo-request-hits) "body must not reach a blocked server"))
        (finally (ssrf/close! c))))))

(deftest post-upload-timeout-test
  (with-client (assoc (post-opts)
                      :hop-timeout-ms 300
                      :budget-ms 1500
                      :max-request-bytes 4194304)
    (fn [c]
      (let [r (ssrf/request c (url "a.test" "/no-read-upload")
                            {:method :post :body (byte-array (* 3 1024 1024))})]
        (is (map? r) (pr-str r))
        (is (false? (:ok? r)) (pr-str r))
        (is (#{:ssrf/timeout :ssrf/budget-exhausted} (get-in r [:error :code]))
            (pr-str r))))))

(deftest pre-write-peer-validation-test
  (let [c (ssrf/make-client)
        opts (:opts c)
        calls (atom 0)
        delegate (reify HttpConnectionFactory
                   (^HttpConnection createConnection [_ ^Socket _socket]
                     (swap! calls inc)
                     nil))
        wrap @#'client/peer-validating-connection-factory
        wrapped (wrap delegate opts)]
    (try
      (let [[^Socket sock ^Socket accepted] (connected-loopback-socket)]
        (try
          (testing "blocked socket peer throws IOException before delegate runs"
            (let [ex (try (.createConnection ^HttpConnectionFactory wrapped sock)
                          nil
                          (catch IOException e e))]
              (is (instance? IOException ex))
              (is (re-find #"blocked non-public destination" (.getMessage ex)))
              (is (zero? @calls))))
          (testing "allowed socket peer delegates"
            (let [allowed (wrap delegate (assoc opts :allow-loopback? true))]
              (is (nil? (.createConnection ^HttpConnectionFactory allowed sock)))
              (is (= 1 @calls))))
          (finally
            (.close sock)
            (.close accepted))))
      (finally (ssrf/close! c)))))

;; ---------------------------------------------------------------------------
;; Pass 5: header merge semantics and 3xx body retention (issue #3, PR #30)
;; ---------------------------------------------------------------------------

(deftest header-merge-semantics-test
  (testing "client default and per-call headers are both sent"
    (with-client (assoc (base-opts) :headers {"X-Default" "from-default"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/echo-headers")
                              {:headers {"X-Call" "from-call"}})
              h (parse-header-echo (:body r))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "from-default" (get h "x-default")) (pr-str h))
          (is (= "from-call" (get h "x-call")) (pr-str h))))))

  (testing "per-call Authorization overrides the client default"
    (with-client (assoc (base-opts) :headers {"Authorization" "Bearer default"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/echo-auth")
                              {:headers {"Authorization" "Bearer call"}})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "auth=Bearer call" (:body r)))))))

  (testing "mixed-case per-call override replaces the default value case-insensitively"
    (with-client (assoc (base-opts) :headers {"X-Mixed" "from-default"
                                              "Authorization" "Bearer default"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/echo-headers")
                              {:headers {"x-MIXED" "from-call"
                                         "AUTHORIZATION" "Bearer mixed-call"}})
              h (parse-header-echo (:body r))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "from-call" (get h "x-mixed")) (pr-str h))
          (is (= "Bearer mixed-call" (get h "authorization")) (pr-str h))))))

  (testing "client default Cookie is kept same-origin and stripped cross-origin"
    (with-client (assoc (base-opts) :headers {"Cookie" "session=secret"
                                              "Authorization" "Bearer default"})
      (fn [c]
        (let [r1 (ssrf/request c (url "a.test" "/redir-same-headers"))
              h1 (parse-header-echo (:body r1))]
          (is (true? (:ok? r1)) (pr-str r1))
          (is (= "session=secret" (get h1 "cookie")) (pr-str h1))
          (is (= "Bearer default" (get h1 "authorization")) (pr-str h1)))
        (let [r2 (ssrf/request c (url "a.test" "/redir-cross-headers"))
              h2 (parse-header-echo (:body r2))]
          (is (true? (:ok? r2)) (pr-str r2))
          (is (= (url "b.test" "/echo-headers") (:final-url r2)) (pr-str r2))
          (is (= "none" (get h2 "cookie")) (pr-str h2))
          (is (= "none" (get h2 "authorization")) (pr-str h2))))))

  (testing "forbidden headers are rejected from client defaults and per-call headers"
    (doseq [h [{"Host" "evil.example"}
               {"Connection" "keep-alive"}
               {"Accept-Encoding" "gzip"}
               {"Transfer-Encoding" "chunked"}
               {"TE" "trailers"}
               {"Content-Length" "999"}
               {"Expect" "100-continue"}]]
      (let [e (try (ssrf/make-client (assoc (base-opts) :headers h))
                   nil
                   (catch clojure.lang.ExceptionInfo ex ex))]
        (is (some? e) (pr-str h))
        (is (= :ssrf/invalid-header (:code (ex-data e))) (pr-str [h (ex-data e)]))))
    (with-client (base-opts)
      (fn [c]
        (doseq [h [{"Host" "evil.example"}
                   {"Connection" "keep-alive"}
                   {"Accept-Encoding" "gzip"}
                   {"Transfer-Encoding" "chunked"}
                   {"TE" "trailers"}
                   {"Content-Length" "999"}
                   {"Expect" "100-continue"}
                   {"Upgrade" "h2c"}
                   {"Proxy-Connection" "keep-alive"}
                   {"Trailer" "X-Trailer"}]]
          (let [r (ssrf/request c (url "a.test" "/echo-headers") {:headers h})]
            (is (false? (:ok? r)) (pr-str h))
            (is (= :ssrf/invalid-header (get-in r [:error :code])) (pr-str [h r])))))))

  (testing "case-insensitive duplicate header names in one per-call map are rejected"
    (with-client (base-opts)
      (fn [c]
        (doseq [h [{"X-Dup" "a" "x-dup" "b"}
                   {:X-Dup "a" "x-dup" "b"}
                   {"Authorization" "a" "AUTHORIZATION" "b"}]]
          (let [r (ssrf/request c (url "a.test" "/ok") {:headers h})]
            (is (false? (:ok? r)) (pr-str h))
            (is (= :ssrf/invalid-header (get-in r [:error :code])) (pr-str [h r])))))))

  (testing "case-insensitive duplicate header names in client defaults are rejected"
    (let [e (try (ssrf/make-client (assoc (base-opts) :headers {"X-Dup" "a" "x-dup" "b"}))
                 nil
                 (catch clojure.lang.ExceptionInfo ex ex))]
      (is (instance? clojure.lang.ExceptionInfo e))
      (is (= :ssrf/invalid-header (:code (ex-data e)))))))

(deftest user-agent-precedence-test
  (testing ":user-agent is the fallback when no User-Agent header is supplied"
    (with-client (assoc (base-opts) :user-agent "client-ua/1.0")
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/echo-headers"))
              h (parse-header-echo (:body r))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "client-ua/1.0" (get h "user-agent")) (pr-str h))))))

  (testing "client default User-Agent header wins over :user-agent"
    (with-client (assoc (base-opts)
                        :user-agent "client-ua/1.0"
                        :headers {"User-Agent" "default-header-ua/2.0"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/echo-headers"))
              h (parse-header-echo (:body r))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "default-header-ua/2.0" (get h "user-agent")) (pr-str h))))))

  (testing "per-call User-Agent header wins over default header and :user-agent"
    (with-client (assoc (base-opts)
                        :user-agent "client-ua/1.0"
                        :headers {"User-Agent" "default-header-ua/2.0"})
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/echo-headers")
                              {:headers {"USER-AGENT" "per-call-ua/3.0"}})
              h (parse-header-echo (:body r))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "per-call-ua/3.0" (get h "user-agent")) (pr-str h)))))))

(deftest non-followed-3xx-body-test
  (testing "302 with :follow-redirects? false returns bounded body and truncation flag"
    (with-client (assoc (base-opts) :max-response-bytes 100)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/redirect-with-big-body")
                              {:follow-redirects? false})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 302 (:status r)))
          (is (= 1 (count (:hops r))))
          (is (= 100 (count (:body r))))
          (is (= (apply str (repeat 100 "r")) (:body r)))
          (is (true? (:truncated? r)))
          (is (true? (get-in r [:hops 0 :truncated?])))))))

  (testing "302 without Location returns bounded body and truncation flag"
    (with-client (assoc (base-opts) :max-response-bytes 100)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/no-location-big-body"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 302 (:status r)))
          (is (= 1 (count (:hops r))))
          (is (= 100 (count (:body r))))
          (is (= (apply str (repeat 100 "n")) (:body r)))
          (is (true? (:truncated? r)))))))

  (testing "small final 3xx body is returned untruncated"
    (with-client (base-opts)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/redirect-with-body")
                              {:follow-redirects? false})]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "redirect-body" (:body r)))
          (is (false? (:truncated? r)))))))

  (testing "fragment-only redirect returns bounded body in one hop"
    (with-client (assoc (base-opts) :max-response-bytes 64)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/fragment-only-body"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 302 (:status r)))
          (is (= 1 (count (:hops r))))
          (is (= (url "a.test" "/fragment-only-body") (:final-url r)))
          (is (= "#section" (get-in r [:headers "location"])))
          (is (= 64 (count (:body r))))
          (is (= (apply str (repeat 64 "f")) (:body r)))
          (is (true? (:truncated? r)))
          (is (true? (get-in r [:hops 0 :truncated?])))))))

  (testing "followed 302 chain still discards intermediate bodies without reading"
    (with-client (assoc (base-opts) :max-response-bytes 100)
      (fn [c]
        (let [r (ssrf/request c (url "a.test" "/body-chain-1"))]
          (is (true? (:ok? r)) (pr-str r))
          (is (= 200 (:status r)))
          (is (= "hello" (:body r)))
          (is (false? (:truncated? r)))
          (is (= 3 (count (:hops r))))
          (is (= [302 302 200] (mapv :status (:hops r))))
          (is (= [false false false] (mapv :truncated? (:hops r)))))))))

(deftest resolve-redirects-omits-body-test
  (with-client (base-opts)
    (fn [c]
      (doseq [path ["/redirect-with-body" "/no-location-big-body" "/fragment-only-body"]]
        (let [r (ssrf/resolve-redirects c (url "a.test" path))]
          (is (true? (:ok? r)) (pr-str [path r]))
          (is (not (contains? r :body)) (pr-str [path r])))))))
