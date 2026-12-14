(ns qrsl.ssrf.rebinding-test
  "Zero-connection proofs and DNS-rebinding / redirect-to-loopback tests.

  A real HttpServer is bound on 127.0.0.1 and increments an atomic counter for
  every request it receives. Every blocked case below must leave that counter
  at 0: the destination is never contacted."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [qrsl.ssrf.client :as client]
            [qrsl.ssrf.core :as ssrf]
            [qrsl.ssrf.test-support :as ts])
  (:import (java.net InetAddress InetSocketAddress)
           (java.util.concurrent.atomic AtomicLong)
           (org.apache.hc.client5.http.protocol HttpClientContext)
           (org.apache.hc.core5.http EndpointDetails)
           (org.apache.hc.core5.http.message BasicClassicHttpResponse)
           (org.apache.hc.core5.util Timeout)))

(def ^:private counter (AtomicLong. 0))
(def ^:private server-atom (atom nil))

(defn- blocked-handler [^com.sun.net.httpserver.HttpExchange ex]
  (.incrementAndGet counter)
  (ts/send-response ex 200 "reached"))

(use-fixtures
  :once
  (fn [f]
    (.set counter 0)
    (reset! server-atom (ts/start-server blocked-handler))
    (try
      (f)
      (finally
        (ts/stop-server @server-atom)
        (reset! server-atom nil)))))

(defn- blocked-port []
  (:port @server-atom))

(defn- with-client [opts f]
  (let [c (ssrf/make-client opts)]
    (try (f c) (finally (ssrf/close! c)))))

(defn- assert-blocked
  "Run a request that must be refused as :ssrf/blocked-ip, then assert the
  local server was never contacted."
  [opts url]
  (let [before (.get counter)
        r (with-client opts (fn [c] (ssrf/request c url)))]
    (is (false? (:ok? r)) (str "expected block for " url " got " (pr-str r)))
    (is (= :ssrf/blocked-ip (get-in r [:error :code]))
        (str "expected :ssrf/blocked-ip for " url " got " (pr-str r)))
    (is (= before (.get counter))
        (str "local server was contacted for blocked URL " url))
    r))

;; ---------------------------------------------------------------------------
;; Direct request to loopback / private literals
;; ---------------------------------------------------------------------------

(deftest blocked-direct-request-test
  (let [port (blocked-port)
        before (.get counter)]
    (testing "127.0.0.1 is blocked by default"
      (with-client {}
        (fn [c]
          (let [r (ssrf/request c (str "http://127.0.0.1:" port "/"))]
            (is (false? (:ok? r)))
            (is (= :ssrf/blocked-ip (get-in r [:error :code])))
            (is (= "127.0.0.1" (get-in r [:error :address]))))))
      (is (= before (.get counter)) "127.0.0.1 must never be contacted"))

    (testing "localhost resolved to loopback is blocked"
      (let [r (assert-blocked {:resolver (fn [_] [(InetAddress/getByName "127.0.0.1")])}
                              (str "http://localhost:" port "/"))]
        (is (= "127.0.0.1" (get-in r [:error :address])))))

    (testing "IPv4-mapped IPv6 literal [::ffff:127.0.0.1] is blocked"
      (assert-blocked {} (str "http://[::ffff:127.0.0.1]:" port "/")))

    (testing "IPv4-mapped in hex form [::ffff:7f00:1] is blocked"
      (assert-blocked {} (str "http://[::ffff:7f00:1]:" port "/")))

    (testing "6to4 [2002:7f00:1::] is blocked"
      (assert-blocked {} (str "http://[2002:7f00:1::]:" port "/")))

    (testing "Teredo [2001::1] is blocked"
      (assert-blocked {} (str "http://[2001::1]:" port "/")))

    (testing "NAT64 [64:ff9b::127.0.0.1] is blocked"
      (assert-blocked {} (str "http://[64:ff9b::127.0.0.1]:" port "/")))

    (testing "NAT64 local-use [64:ff9b:1::7f00:1] is blocked"
      (assert-blocked {} (str "http://[64:ff9b:1::7f00:1]:" port "/")))

    (testing "other loopback / link-local spellings are blocked"
      (doseq [u [(str "http://[::1]:" port "/")
                 (str "http://[0:0:0:0:0:0:0:1]:" port "/")
                 (str "http://[fe80::1%25eth0]:" port "/")
                 (str "http://[::]:" port "/")]]
        (assert-blocked {} u)))

    (testing "alternate IPv4 notations are normalized and blocked"
      (doseq [u [(str "http://2130706433:" port "/")
                 (str "http://0x7f000001:" port "/")
                 (str "http://0x7f.1:" port "/")
                 (str "http://0177.0.0.1:" port "/")
                 (str "http://127.1:" port "/")
                 (str "http://127.0.0.1.:" port "/")]]
        (assert-blocked {} u)))

    (testing "counter is strictly zero after every blocked case"
      (is (= before (.get counter))))))

;; ---------------------------------------------------------------------------
;; DNS rebinding
;; ---------------------------------------------------------------------------

(deftest dns-rebinding-test
  (let [port (blocked-port)
        before (.get counter)]
    (testing "resolver returns a public IP on the first lookup and 127.0.0.1 on the second"
      (let [calls (atom 0)
            resolver (fn [_]
                       (let [n (swap! calls inc)]
                         (if (= 1 n)
                           [(InetAddress/getByName "93.184.216.34")]
                           [(InetAddress/getByName "127.0.0.1")])))
            r (with-client {:resolver resolver :budget-ms 2000 :hop-timeout-ms 500}
                (fn [c] (ssrf/request c (str "http://rebind.test:" port "/"))))]
        (is (false? (:ok? r)))
        (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
        (is (= "127.0.0.1" (get-in r [:error :address])))
        (is (>= @calls 2) "DNS must be consulted at connect time, not only in the pre-check")))

    (testing "a DNS answer set mixing a public and a private address is refused"
      (let [r (assert-blocked
               {:resolver (fn [_] [(InetAddress/getByName "93.184.216.34")
                                   (InetAddress/getByName "127.0.0.1")])}
               (str "http://mixed.test:" port "/"))]
        (is (= "127.0.0.1" (get-in r [:error :address])))))

    (testing "a rebinding resolver that returns loopback first is refused before connecting"
      (assert-blocked {:resolver (fn [_] [(InetAddress/getByName "127.0.0.1")])}
                      (str "http://private.test:" port "/")))

    (testing "counter is strictly zero after every rebinding case"
      (is (= before (.get counter))))))

;; ---------------------------------------------------------------------------
;; Redirect from an allowed host to loopback
;; ---------------------------------------------------------------------------

(defn- candidate-bind-hosts []
  (let [local (try
                (let [addr (InetAddress/getLocalHost)]
                  (when-not (.isLoopbackAddress addr)
                    (.getHostAddress addr)))
                (catch Exception _ nil))]
    (cond-> ["::1"] local (conj local))))

(defn- try-start-server [host handler]
  (try
    (ts/start-server host handler)
    (catch Exception _ nil)))

(deftest redirect-to-loopback-test
  (let [port-b (blocked-port)
        before (.get counter)
        started (atom nil)
        allow-host (atom nil)]
    (try
      (doseq [host (candidate-bind-hosts)
              :when (nil? @started)]
        (let [state (try-start-server
                     host
                     (fn [ex]
                       (ts/send-redirect ex 302 (str "http://127.0.0.1:" port-b "/"))))]
          (when state
            (reset! started state)
            (reset! allow-host host))))
      (is (some? @started) "could not bind an allowed test host (tried ::1 and local address)")
      (when @started
        (let [{:keys [host port]} @started
              host-url (if (str/includes? host ":")
                         (str "[" host "]")
                         host)
              start-url (str "http://" host-url ":" port "/redirect")
              c (ssrf/make-client {:allow-addresses #{host}
                                   :budget-ms 2000
                                   :hop-timeout-ms 1000})
              r (try (ssrf/request c start-url) (finally (ssrf/close! c)))]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
          (is (= 2 (get-in r [:error :hop])) "the redirect target is refused at hop 2")
          (is (= (str "http://127.0.0.1:" port-b "/") (get-in r [:error :url])))
          (is (= 2 (count (:hops r))) "the allowed hop plus the blocked hop are recorded")
          (is (= 302 (get-in r [:hops 0 :status])))
          (is (true? (get-in r [:hops 1 :blocked])))
          (is (= before (.get counter)) "127.0.0.1 received zero connections via redirect")))
      (finally
        (when @started (ts/stop-server @started))))))

;; ---------------------------------------------------------------------------
;; Defense in depth: post-connect peer-IP verification
;; ---------------------------------------------------------------------------

(deftest post-connect-peer-verification-test
  (let [remote (InetSocketAddress. (InetAddress/getByName "127.0.0.1") 80)
        local (InetSocketAddress. (InetAddress/getByName "127.0.0.1") 40000)
        mk-ctx (fn []
                 (let [ctx (HttpClientContext/create)
                       ep (proxy [EndpointDetails] [remote local (Timeout/ofMilliseconds 1000)]
                            (getRequestCount [] 0)
                            (getResponseCount [] 0)
                            (getSentBytesCount [] 0)
                            (getReceivedBytesCount [] 0))]
                   (.setEndpointDetails ctx ep)
                   ctx))
        resp (BasicClassicHttpResponse. 200)
        deadline (+ (System/currentTimeMillis) 1000)
        handle @#'qrsl.ssrf.client/handle-response]
    (testing "a blocked remote address is rejected inside the response handler"
      (let [r (handle (mk-ctx) resp nil client/defaults "GET" deadline true)]
        (is (true? (:peer-blocked r)))
        (is (= "127.0.0.1" (:address r)))))
    (testing "the same peer passes when loopback is explicitly allowed (test mode)"
      (let [r (handle (mk-ctx) resp nil (assoc client/defaults :allow-loopback? true)
                      "GET" deadline true)]
        (is (not (:peer-blocked r)))
        (is (= 200 (:status r)))
        (is (= "127.0.0.1" (:peer-address r)))))))
