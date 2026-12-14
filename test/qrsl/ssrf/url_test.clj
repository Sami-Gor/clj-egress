(ns qrsl.ssrf.url-test
  (:require [clojure.test :refer [deftest is testing]]
            [qrsl.ssrf.url :as url])
  (:import (java.util Locale)))

(defn- parsed [s]
  (let [r (url/parse-url s)]
    (is (true? (:ok? r)) (pr-str r))
    (:url r)))

(deftest query-only-and-fragment-only-location-test
  (let [base (parsed "http://example.com/a/b")
        base-q (parsed "http://example.com/a/b?x=1")]
    (testing "query-only Location keeps the base path (RFC 3986 5.2.2)"
      (let [r (url/resolve-location base "?q=2")]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "http://example.com/a/b?q=2" (get-in r [:url :href])))
        (is (= "/a/b" (get-in r [:url :path])))
        (is (= "q=2" (get-in r [:url :query])))))

    (testing "query-only Location replaces an existing base query"
      (let [r (url/resolve-location base-q "?q=2")]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "http://example.com/a/b?q=2" (get-in r [:url :href])))))

    (testing "empty query (bare ?) keeps the base path"
      (let [r (url/resolve-location base "?")]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "http://example.com/a/b?" (get-in r [:url :href])))))

    (testing "fragment-only Location keeps base path and query"
      (let [r (url/resolve-location base-q "#frag")]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "http://example.com/a/b?x=1" (get-in r [:url :href])))
        (is (= "frag" (get-in r [:url :fragment])))))

    (testing "absolute-path and relative-path resolution still work"
      (is (= "http://example.com/c"
             (get-in (url/resolve-location base "../c") [:url :href])))
      (is (= "http://example.com/a/c"
             (get-in (url/resolve-location base "c") [:url :href]))))))

(deftest locale-independent-url-handling-test
  (let [prev (Locale/getDefault)]
    (try
      (Locale/setDefault (Locale. "tr" "TR"))
      (testing "uppercase I in scheme/host is lower-cased with Locale/ROOT"
        (let [r (url/parse-url "HTTP://BING.COM/Path")]
          (is (true? (:ok? r)) (pr-str r))
          (is (= "http" (get-in r [:url :scheme])))
          (is (= "bing.com" (get-in r [:url :host])))))
      (testing "sensitive header stripping is locale-independent"
        (is (= {"X-Test" "1"}
               (url/strip-sensitive-headers {"AUTHORIZATION" "Bearer x"
                                             "Cookie" "a=b"
                                             "PROXY-AUTHORIZATION" "z"
                                             "X-Test" "1"}))))
      (finally
        (Locale/setDefault prev)))))
