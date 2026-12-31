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
                 (str "http://[::]:" port "/")]]
        (assert-blocked {} u)))

    (testing "IPv6 zone IDs are rejected as invalid host before classification"
      (let [r (with-client {} (fn [c] (ssrf/request c (str "http://[fe80::1%25eth0]:" port "/"))))]
        (is (false? (:ok? r)))
        (is (= :ssrf/invalid-host (get-in r [:error :code])))
        (is (= "IPv6 zone IDs are not supported" (get-in r [:error :message])))
        (is (= before (.get counter)) "zone-ID URL must never be contacted")))

    (testing "alternate IPv4 notations are normalized and blocked"
      (doseq [u [(str "http://2130706433:" port "/")
                 (str "http://0x7f000001:" port "/")
                 (str "http://0x7f.1:" port "/")
                 (str "http://0177.0.0.1:" port "/")
                 (str "http://127.1:" port "/")]]
        (assert-blocked {} u)))

    (testing "counter is strictly zero after every blocked case"
      (is (= before (.get counter))))))

;; ---------------------------------------------------------------------------
;; DNS rebinding
;; ---------------------------------------------------------------------------

(deftest dns-rebinding-test
  (let [port (blocked-port)
        before (.get counter)]
    (testing "a hostname whose single answer is 127.0.0.1 is blocked with exactly one lookup"
      (let [calls (atom 0)
            resolver (fn [_]
                       (swap! calls inc)
                       [(InetAddress/getByName "127.0.0.1")])
            r (with-client {:resolver resolver :budget-ms 2000 :hop-timeout-ms 500}
                (fn [c] (ssrf/request c (str "http://rebind.test:" port "/"))))]
        (is (false? (:ok? r)) (pr-str r))
        (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
        (is (= "127.0.0.1" (get-in r [:error :address])))
        (is (= 1 @calls) "strictly one DNS lookup per hop (no pre-check lookup)")))

    (testing "a single DNS answer mixing a public and a private address is refused in one lookup"
      (let [calls (atom 0)
            resolver (fn [_]
                       (swap! calls inc)
                       [(InetAddress/getByName "93.184.216.34")
                        (InetAddress/getByName "127.0.0.1")])
            r (with-client {:resolver resolver :budget-ms 2000 :hop-timeout-ms 500}
                (fn [c] (ssrf/request c (str "http://mixed.test:" port "/"))))]
        (is (false? (:ok? r)) (pr-str r))
        (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
        (is (= "127.0.0.1" (get-in r [:error :address])))
        (is (= 1 @calls))))

    (testing "counter is strictly zero after every rebinding case"
      (is (= before (.get counter))))))

;; ---------------------------------------------------------------------------
;; Redirect from an allowed host to loopback
;; ---------------------------------------------------------------------------

(defn- candidate-bind-hosts
  "Ordered bind candidates for an allowed (non-127.0.0.1) local test host.
  Prefer 127.0.0.2, which Linux's 127/8 loopback accepts without IPv6; then
  ::1 (for hosts where 127.0.0.2 is not assignable, e.g. default macOS); then
  a non-loopback local address as a last resort. Tests skip explicitly when
  none of the candidates can bind."
  []
  (let [local (try
                (let [addr (InetAddress/getLocalHost)]
                  (when-not (.isLoopbackAddress addr)
                    (.getHostAddress addr)))
                (catch Exception _ nil))]
    (distinct (cond-> ["127.0.0.2" "::1"] local (conj local)))))

(defn- try-start-server [host handler]
  (try
    (ts/start-server host handler)
    (catch Exception _ nil)))

(defn- start-allowed-server
  "Start `handler` on the first bindable candidate host, returning its server
  state, or nil when the environment cannot bind any allowed test host."
  [handler]
  (some (fn [host]
          (try-start-server host handler))
        (candidate-bind-hosts)))

(deftest redirect-to-loopback-test
  (let [port-b (blocked-port)
        before (.get counter)
        started (start-allowed-server
                 (fn [ex]
                   (ts/send-redirect ex 302 (str "http://127.0.0.1:" port-b "/"))))]
    (if-not started
      (println "SKIP redirect-to-loopback-test: no bindable allowed test host"
               "(tried 127.0.0.2, ::1, and any non-loopback local address)")
      (try
        (let [{:keys [host port]} started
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
          (is (= before (.get counter)) "127.0.0.1 received zero connections via redirect"))
        (finally
          (ts/stop-server started))))))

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
      (let [r (handle (mk-ctx) resp client/defaults "GET" deadline deadline true
                      (constantly true))]
        (is (true? (:peer-blocked r)))
        (is (= "127.0.0.1" (:address r)))))
    (testing "the same peer passes when loopback is explicitly allowed (test mode)"
      (let [r (handle (mk-ctx) resp (assoc client/defaults :allow-loopback? true)
                      "GET" deadline deadline true (constantly true))]
        (is (not (:peer-blocked r)))
        (is (= 200 (:status r)))
        (is (= "127.0.0.1" (:peer-address r)))))))

;; ---------------------------------------------------------------------------
;; Exactly one DNS lookup per hop
;; ---------------------------------------------------------------------------

(deftest one-dns-lookup-per-hop-test
  (let [before (.get counter)
        srv (ts/start-server
             "127.0.0.1"
             (fn [ex]
               (let [p (ts/path ex)]
                 (cond
                   (= p "/ok") (ts/send-response ex 200 "hello")
                   (= p "/r1") (ts/send-redirect ex 302 "/r2")
                   (= p "/r2") (ts/send-redirect ex 302 "/ok")
                   (= p "/head-405") (if (= "HEAD" (.getRequestMethod ex))
                                       (ts/send-response ex 405 "")
                                       (ts/send-response ex 200 "fallback"))
                   :else (ts/send-response ex 404 "not found")))))
        calls (atom 0)
        resolver (fn [_]
                   (swap! calls inc)
                   [(InetAddress/getByName "127.0.0.1")])
        c (ssrf/make-client {:allow-loopback? true
                             :resolver resolver
                             :budget-ms 3000
                             :hop-timeout-ms 1000})]
    (try
      (let [base (str "http://a.test:" (:port srv))]
        (testing "normal hostname request performs exactly 1 DNS lookup"
          (reset! calls 0)
          (let [r (ssrf/request c (str base "/ok"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= 1 (count (:hops r))))
            (is (= 1 @calls) "one DNS lookup for a one-hop request")))

        (testing "multi-hop redirect performs 1 lookup per hop"
          (reset! calls 0)
          (let [r (ssrf/request c (str base "/r1"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= 3 (count (:hops r))))
            (is (= 3 @calls) "three hops, three lookups: strictly one per hop")))

        (testing "HEAD -> GET fallback within one hop still performs 1 lookup"
          (reset! calls 0)
          (let [r (ssrf/resolve-redirects c (str base "/head-405"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= 200 (:status r)))
            (is (= "GET" (get-in r [:hops 0 :method])))
            (is (= 1 @calls) "the fallback reuses the hop's validated resolution")))

        (testing "IP literals never reach DNS"
          (reset! calls 0)
          (let [r (ssrf/request c (str "http://127.0.0.1:" (:port srv) "/ok"))]
            (is (true? (:ok? r)) (pr-str r))
            (is (= 0 @calls)))))

      (testing "a blocked IP literal is refused before DNS or HC5"
        (reset! calls 0)
        (let [r (with-client {:resolver resolver
                              :budget-ms 2000
                              :hop-timeout-ms 500}
                   (fn [c2] (ssrf/request c2 (str "http://127.0.0.1:" (:port srv) "/ok"))))]
          (is (false? (:ok? r)))
          (is (= :ssrf/blocked-ip (get-in r [:error :code])))
          (is (= 0 @calls) "blocked literal never triggers a DNS lookup")))

      (testing "the blocked server counter is still zero"
        (is (= before (.get counter))))
      (finally
        (ssrf/close! c)
        (ts/stop-server srv)))))

;; ---------------------------------------------------------------------------
;; DNS rebinding across two hops
;; ---------------------------------------------------------------------------

(deftest two-hop-dns-rebinding-test
  (let [port-b (blocked-port)
        before (.get counter)
        started (start-allowed-server
                 (fn [ex]
                   (ts/send-redirect ex 302 (str "http://hop2.test:" port-b "/"))))]
    (if-not started
      (println "SKIP two-hop-dns-rebinding-test: no bindable allowed test host"
               "(tried 127.0.0.2, ::1, and any non-loopback local address)")
      (try
        ;; Hop 1 is an allowed host (bound on 127.0.0.2, ::1, or the host's LAN address).
        (let [{:keys [host port]} started
              calls (atom {"hop1.test" 0 "hop2.test" 0})
              resolver (fn [h]
                         (swap! calls update h (fnil inc 0))
                         [(InetAddress/getByName
                           (case h
                             "hop1.test" host
                             "hop2.test" "127.0.0.1"
                             h))])
              c (ssrf/make-client {:allow-addresses #{host}
                                   :resolver resolver
                                   :budget-ms 3000
                                   :hop-timeout-ms 1000})
              r (try (ssrf/request c (str "http://hop1.test:" port "/redirect"))
                     (finally (ssrf/close! c)))]
          (is (false? (:ok? r)) (pr-str r))
          (is (= :ssrf/blocked-ip (get-in r [:error :code])) (pr-str r))
          (is (= "127.0.0.1" (get-in r [:error :address])))
          (is (= 2 (get-in r [:error :hop])) "blocked on hop 2")
          (is (= (str "http://hop2.test:" port-b "/") (get-in r [:error :url])))
          (is (= 2 (count (:hops r))))
          (is (= 302 (get-in r [:hops 0 :status])))
          (is (true? (get-in r [:hops 1 :blocked])))
          (is (= 1 (get @calls "hop1.test")) "one lookup for hop 1")
          (is (= 1 (get @calls "hop2.test")) "one lookup for hop 2")
          (is (= 2 (reduce + (vals @calls))) "strictly one lookup per hop")
          (is (= before (.get counter)) "127.0.0.1 received zero connections via the rebinding hop"))
        (finally
          (ts/stop-server started))))))
