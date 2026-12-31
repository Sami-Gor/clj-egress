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

(deftest url-parsing-test
  (testing "valid URLs are parsed and canonicalized"
    (let [u (parsed "http://example.com/")]
      (is (= "http" (:scheme u)))
      (is (= "example.com" (:host u)))
      (is (= 80 (:port u)))
      (is (= "/" (:path u)))
      (is (= "http://example.com/" (:href u))))
    (let [u (parsed "https://Example.COM:443/Path?x=1#frag")]
      (is (= "https" (:scheme u)))
      (is (= "example.com" (:host u)))
      (is (= 443 (:port u)))
      (is (= "/Path" (:path u)))
      (is (= "x=1" (:query u)))
      (is (= "frag" (:fragment u)))
      (is (= "https://example.com/Path?x=1" (:href u))))
    (let [u (parsed "http://example.com:8080/a")]
      (is (= 8080 (:port u)))
      (is (= "http://example.com:8080/a" (:href u))))
    (let [u (parsed "http://127.1/")]
      (is (= "127.0.0.1" (:host u)))
      (is (= "http://127.0.0.1/" (:href u))))
    (let [u (parsed "http://[2001:db8::1]:8080/")]
      (is (true? (:ipv6? u)))
      (is (= "2001:db8::1" (:host u)))
      (is (= "http://[2001:db8::1]:8080/" (:href u))))
    (let [u (parsed "http://example.com")]
      (is (= "/" (:path u)))))

  (testing "invalid URLs return the expected structured error codes"
    (doseq [[input code] [[nil :ssrf/invalid-url]
                          [42 :ssrf/invalid-url]
                          ["" :ssrf/invalid-url]
                          ["ftp://example.com/" :ssrf/unsupported-scheme]
                          ["javascript:alert(1)" :ssrf/unsupported-scheme]
                          ["http://user:pass@example.com/" :ssrf/credentials-in-url]
                          ["http://example.com:99999/" :ssrf/invalid-port]
                          ["http://example.com:abc/" :ssrf/invalid-port]
                          ["http:///path" :ssrf/invalid-host]
                          ["http://exa mple.com/" :ssrf/invalid-url]
                          ["http://exa\\mple.com/" :ssrf/invalid-url]
                          ["http://exa%6dple.com/" :ssrf/invalid-host]
                          ["http://[::1" :ssrf/invalid-host]
                          ["http://example.com:80:90/" :ssrf/invalid-host]]]
      (let [r (url/parse-url input)]
        (is (false? (:ok? r)) (pr-str input))
        (is (= code (get-in r [:error :code])) (pr-str [input r]))))))

(deftest ipv6-zone-id-rejection-test
  (doseq [input ["http://[fe80::1%eth0]/"
                 "http://[fe80::1%]/"
                 "http://[fe80::1%25eth0]/"]]
    (let [r (url/parse-url input)]
      (is (false? (:ok? r)) input)
      (is (= :ssrf/invalid-host (get-in r [:error :code])) (pr-str [input r]))
      (is (= "IPv6 zone IDs are not supported" (get-in r [:error :message]))
          (pr-str [input r]))))
  (let [r (url/parse-url "http://[::1]/")]
    (is (true? (:ok? r)) (pr-str r))
    (is (true? (get-in r [:url :ipv6?])))))

(deftest relative-location-forms-test
  (let [base (parsed "http://example.com/a/b")]
    (testing "network-path references"
      (let [r (url/resolve-location base "//evil.com/x")]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "evil.com" (get-in r [:url :host])))
        (is (= "http://evil.com/x" (get-in r [:url :href]))))
      (let [r (url/resolve-location base "//127.0.0.1/x")]
        (is (true? (:ok? r)) (pr-str r))
        (is (= "127.0.0.1" (get-in r [:url :host])))
        (is (= "http://127.0.0.1/x" (get-in r [:url :href])))))
    (testing "absolute and dot-relative paths"
      (is (= "http://example.com/path"
             (get-in (url/resolve-location base "/path") [:url :href])))
      (is (= "http://example.com/path"
             (get-in (url/resolve-location base "../path") [:url :href])))
      (is (= "http://example.com/a/path"
             (get-in (url/resolve-location base "path") [:url :href]))))
    (testing "query-only and scheme-relative absolute forms"
      (is (= "http://example.com/a/b?q=1"
             (get-in (url/resolve-location base "?q=1") [:url :href])))
      (is (= "https://other.example/z"
             (get-in (url/resolve-location base "https://other.example/z") [:url :href]))))))

(deftest bad-redirect-test
  (let [base (parsed "http://example.com/a/b")]
    (doseq [loc [42 "" "   "
                 (apply str (repeat 2049 "a"))
                 "/pa th"
                 "/pa	th"
                 "/ok\r\nX: y"
                 "/ok\u0000"
                 "/ok\u0001"
                 "/ok\u001f"
                 "/ok\u007f"
                 "http://evil.example\\@good.example/"
                 "http://[::1"]]
      (let [r (url/resolve-location base loc)]
        (is (false? (:ok? r)) (pr-str loc))
        (is (= :ssrf/bad-redirect (get-in r [:error :code])) (pr-str [loc r]))))
    (testing "non-http(s) absolute schemes are refused distinctly"
      (doseq [loc ["javascript:alert(1)" "ftp://example.com/x" "data:text/plain,hi"]]
        (let [r (url/resolve-location base loc)]
          (is (false? (:ok? r)) (pr-str loc))
          (is (= :ssrf/unsupported-scheme (get-in r [:error :code])) (pr-str [loc r])))))))

(deftest dot-segment-normalization-test
  (let [u (parsed "http://example.com/a/../b")]
    (is (= "/b" (:path u)))
    (is (= "http://example.com/b" (:href u)))
    (is (= ["http" "example.com" 80] (:origin u))))
  (let [u (parsed "http://example.com/./a")]
    (is (= "/a" (:path u)))
    (is (= "http://example.com/a" (:href u)))
    (is (= ["http" "example.com" 80] (:origin u))))
  (let [u (parsed "http://example.com/a/b/..")]
    (is (= "/a/" (:path u)))
    (is (= "http://example.com/a/" (:href u)))
    (is (= ["http" "example.com" 80] (:origin u)))))

(deftest underscore-hostname-test
  (let [r (url/parse-url "http://foo_bar.example/")]
    (is (false? (:ok? r)))
    (is (= :ssrf/invalid-host (get-in r [:error :code])) (pr-str r)))
  (let [r (url/parse-url "http://foo-bar.example/")]
    (is (true? (:ok? r)) (pr-str r))
    (is (= "foo-bar.example" (get-in r [:url :host])))
    (is (= "http://foo-bar.example/" (get-in r [:url :href])))))

(deftest hostname-hyphen-and-punycode-test
  (testing "leading/trailing hyphens and non-xn-- double hyphens are rejected"
    (doseq [u ["http://-example.test/"
               "http://example-.test/"
               "http://-xn--bcher-kva.test/"
               "http://xn--bcher-kva-.test/"
               "http://ab--cd.example/"
               "http://foo.ab--cd.example/"
               "http://xn--a.example/"
               "http://xn--0.example/"]]
      (let [r (url/parse-url u)]
        (is (false? (:ok? r)) (pr-str u))
        (is (= :ssrf/invalid-host (get-in r [:error :code])) (pr-str [u r])))))
  (testing "valid punycode labels continue to parse"
    (let [r (url/parse-url "http://xn--bcher-kva.example/path")]
      (is (true? (:ok? r)) (pr-str r))
      (is (= "xn--bcher-kva.example" (get-in r [:url :host])))
      (is (= "http://xn--bcher-kva.example/path" (get-in r [:url :href])))))
  (testing "hyphens outside reserved label positions remain valid"
    (doseq [u ["http://a-b.example/"
               "http://a--b.example/"
               "http://foo-bar-baz.example/"]]
      (is (true? (:ok? (url/parse-url u))) (pr-str u))))
  (testing "redirect Locations with invalid hyphen/punycode hosts fail closed"
    (let [base (parsed "http://example.com/a/b")]
      (doseq [loc ["http://-example.test/x"
                   "http://ab--cd.example/x"
                   "http://xn--a.example/x"]]
        (let [r (url/resolve-location base loc)]
          (is (false? (:ok? r)) (pr-str loc))
          (is (= :ssrf/invalid-host (get-in r [:error :code])) (pr-str [loc r])))))))

(deftest hostname-dot-edge-case-test
  (doseq [u ["http://.example/"
             "http://example./"
             "http://example..com/"
             "http://foo..bar/"
             "http://example.com../"
             "http://127.0.0.1./"]]
    (let [r (url/parse-url u)]
      (is (false? (:ok? r)) (pr-str u))
      (is (= :ssrf/invalid-host (get-in r [:error :code])) (pr-str [u r]))))
  (let [base (parsed "http://example.com/a/b")]
    (doseq [loc ["http://example./x" "http://.example/x" "http://foo..bar/x"]]
      (let [r (url/resolve-location base loc)]
        (is (false? (:ok? r)) (pr-str loc))
        (is (= :ssrf/invalid-host (get-in r [:error :code])) (pr-str [loc r]))))))

(deftest whitespace-validation-order-test
  (testing "parse-url validates raw input without trimming"
    (doseq [input [(str \u00A0 "http://example.com/")
                   "http://example.com/ "
                   (str " " (apply str (repeat 8199 "a")))]]
      (let [r (url/parse-url input)]
        (is (false? (:ok? r)) (pr-str input))
        (is (= :ssrf/invalid-url (get-in r [:error :code])) (pr-str [input r])))))
  (testing "resolve-location validates raw Location without trimming"
    (let [base (parsed "http://example.com/a/b")]
      (doseq [loc [" http://example.com/x"
                   "http://example.com/x "
                   (str \u00A0 "/a")]]
        (let [r (url/resolve-location base loc)]
          (is (false? (:ok? r)) (pr-str loc))
          (is (= :ssrf/bad-redirect (get-in r [:error :code])) (pr-str [loc r])))))))

(deftest redirect-location-too-long-test
  (let [base (parsed "http://example.com/a/b")
        r (url/resolve-location base (apply str (repeat 2049 "a")))]
    (is (false? (:ok? r)))
    (is (= :ssrf/bad-redirect (get-in r [:error :code])))
    (is (= "redirect location too long" (get-in r [:error :message])))))

(deftest initial-url-too-long-test
  (testing "initial URLs over max-url-length fail closed with :ssrf/invalid-url"
    (let [long-url (str "http://example.com/" (apply str (repeat url/max-url-length "a")))
          r (url/parse-url long-url)]
      (is (false? (:ok? r)) (pr-str r))
      (is (= :ssrf/invalid-url (get-in r [:error :code])) (pr-str r))
      (is (= (str "URL is too long (maximum " url/max-url-length " characters)")
             (get-in r [:error :message]))
          (pr-str r))))
  (testing "check-url-length enforces the cap before parsing"
    (let [prefix "http://example.com/"
          at-cap (str prefix (apply str (repeat (- url/max-url-length (count prefix)) "a")))]
      (is (= url/max-url-length (count at-cap)))
      (is (nil? (url/check-url-length at-cap)))
      (is (false? (:ok? (url/check-url-length (str at-cap "a")))))
      (is (= :ssrf/invalid-url (get-in (url/check-url-length (str at-cap "a")) [:error :code])))
      (is (= :ssrf/invalid-url (get-in (url/check-url-length "") [:error :code])))
      (is (= :ssrf/invalid-url (get-in (url/check-url-length nil) [:error :code]))))))

(deftest default-port-origin-comparison-test
  (let [u (fn [s] (parsed s))]
    (testing "explicit default ports are equivalent to implicit ones"
      (is (true? (url/same-origin? (u "http://example.com/") (u "http://example.com:80/"))))
      (is (true? (url/same-origin? (u "https://example.com/") (u "https://example.com:443/")))))
    (testing "scheme, port and host changes are cross-origin"
      (is (false? (url/same-origin? (u "http://example.com/") (u "https://example.com/"))))
      (is (false? (url/same-origin? (u "http://example.com/") (u "http://example.com:8080/"))))
      (is (false? (url/same-origin? (u "http://example.com/") (u "http://evil.example/")))))
    (testing "host case and IP canonicalization are origin-equivalent"
      (is (true? (url/same-origin? (u "http://example.com/a") (u "http://EXAMPLE.COM:80/b"))))
      (is (true? (url/same-origin? (u "http://127.0.0.1/") (u "http://2130706433/"))))
      (is (true? (url/same-origin? (u "http://[::1]/") (u "http://[0:0:0:0:0:0:0:1]:80/")))))))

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
