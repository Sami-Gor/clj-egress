(ns qrsl.ssrf.ssrf-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [qrsl.ssrf.client :as client]
            [qrsl.ssrf.core :as ssrf]
            [qrsl.ssrf.test-support :as ts])
  (:import (com.sun.net.httpserver HttpHandler HttpsConfigurator HttpsExchange HttpsServer)
           (java.net InetAddress)
           (java.security KeyStore)
           (java.util Locale)
           (javax.net.ssl ExtendedSSLSession KeyManagerFactory SNIHostName SSLContext)
           (org.apache.hc.client5.http.impl.io PoolingHttpClientConnectionManager)))

;; ---------------------------------------------------------------------------
;; Shared local HTTP server (127.0.0.1, ephemeral port)
;; ---------------------------------------------------------------------------

(def ^:private port-atom (atom nil))
(def ^:private server-atom (atom nil))

(defn- make-handler [port-ref]
  (fn [^com.sun.net.httpserver.HttpExchange ex]
    (let [p (ts/path ex)
          method (.getRequestMethod ex)]
      (cond
        (= p "/ok") (ts/send-response ex 200 "hello")
        (= p "/big") (ts/send-response ex 200 (apply str (repeat 1000 "a")))
        (= p "/echo-auth") (ts/send-response ex 200 (str "auth=" (or (ts/header-value ex "Authorization") "none")))
        (= p "/redir-same") (ts/send-redirect ex 302 "/echo-auth")
        (= p "/redir-cross") (ts/send-redirect ex 302 (str "http://b.test:" @port-ref "/echo-auth"))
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
                    {:user-agent 123} {:headers {" Host" "x"}}
                    {:resolver 42} {:resolver "not-a-fn"}
                    {:allow-addresses ["not-an-ip"]}]]
        (is (thrown? clojure.lang.ExceptionInfo (ssrf/make-client opts)) (pr-str opts)))))))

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
