(ns qrsl.ssrf.client-lifecycle-test
  (:require [clojure.test :refer [deftest is]]
            [qrsl.ssrf.core :as ssrf]))

(deftest normal-exit-closes-client
  (let [client (ssrf/make-client)]
    (is (= :result
           (ssrf/with-client [c client]
             (is (false? @(:closed c)))
             :result)))
    (is (true? @(:closed client)))
    (is (true? (ssrf/close! client)))))

(deftest exceptional-exit-closes-client
  (let [client (ssrf/make-client)
        failure (ex-info "body failed" {})]
    (is (identical? failure
                    (try
                      (ssrf/with-client [c client]
                        (is (false? @(:closed c)))
                        (throw failure))
                      (catch Exception e e))))
    (is (true? @(:closed client)))))
