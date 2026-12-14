(ns qrsl.ssrf.ssrf-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [qrsl.ssrf.core :as ssrf]
            [qrsl.ssrf.test-support :as ts])
  (:import (java.net InetAddress)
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
        (= p "/head-405") (if (= method "HEAD")
                            (ts/send-response ex 405 "")
                            (ts/send-response ex 200 "get-fallback"))
        (str/starts-with? p "/chain/")
        (let [n (parse-long (subs p 7))]
          (if (< n 9)
            (ts/send-redirect ex 302 (str "/chain/" (inc n)))
            (ts/send-response ex 200 "end")))
        (= p "/slow") (do (Thread/sleep 1500)
                          (ts/send-response ex 200 "late"))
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
        (let [r (ssrf/request c (url "a.test" "/slow"))
              elapsed-ms (/ (- (System/nanoTime) started) 1e6)]
          (is (false? (:ok? r)))
          (is (= :ssrf/budget-exhausted (get-in r [:error :code])))
          (is (< elapsed-ms 1200) (str "budget should fire promptly, took " elapsed-ms "ms"))

          (testing "connection is released / no socket leak: a follow-up request succeeds"
            (let [r2 (ssrf/request c (assoc {:url (url "a.test" "/ok")} :budget-ms 2000))]
              (is (true? (:ok? r2)))
              (is (= "hello" (:body r2)))))

          (testing "pool shows no leased connections after cancellation"
            (let [^PoolingHttpClientConnectionManager cm (:conn-manager c)]
              (loop [n 0]
                (let [leased (.getLeased (.getTotalStats cm))]
                  (cond
                    (zero? leased) (is (zero? leased))
                    (>= n 50) (is (zero? leased) (str "connections still leased: " leased))
                    :else (do (Thread/sleep 20) (recur (inc n)))))))))))))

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

(deftest connection-failure-is-total-test
  (with-client (assoc (base-opts) :budget-ms 2000 :hop-timeout-ms 500)
    (fn [c]
      (let [r (ssrf/request c "http://a.test:1/")]
        (is (false? (:ok? r)))
        (is (contains? #{:ssrf/connection-failed :ssrf/timeout} (get-in r [:error :code])))
        (is (string? (get-in r [:error :message])))))))
