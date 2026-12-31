(ns qrsl.ssrf.ip-test
  (:require [clojure.test :refer [deftest is testing]]
            [qrsl.ssrf.ip :as ip]))

(deftest ipv4-blocklist-test
  (testing "every managed / special-purpose IPv4 range is blocked"
    (doseq [s ["0.0.0.0" "0.1.2.3" "10.0.0.0" "10.255.255.255"
               "100.64.0.0" "100.127.255.255"
               "127.0.0.0" "127.0.0.1" "127.255.255.255"
               "169.254.0.0" "169.254.169.254" "169.254.255.255"
               "172.16.0.0" "172.31.255.255"
               "192.0.0.0" "192.0.0.255" "192.0.2.1"
               "192.88.99.1" "192.88.99.2" "192.88.99.255"
               "192.168.0.0" "192.168.1.1" "192.168.255.255"
               "198.18.0.0" "198.19.255.255" "198.51.100.1"
               "203.0.113.1"
               "224.0.0.0" "239.255.255.255"
               "240.0.0.0" "255.255.255.255"]]
      (is (true? (ip/blocked-ipv4? (ip/parse-ipv4 s))) (str "expected blocked: " s))))

  (testing "public IPv4 addresses are allowed"
    (doseq [s ["1.1.1.1" "8.8.8.8" "93.184.216.34" "100.63.255.255" "100.128.0.0"
               "172.15.255.255" "172.32.0.0" "192.0.1.1" "198.17.255.255" "198.20.0.0"
               "223.255.255.255"]]
      (is (false? (ip/blocked-ipv4? (ip/parse-ipv4 s))) (str "expected allowed: " s))))

  (testing "fail closed on nil or non-integer input"
    (is (true? (ip/blocked-ipv4? nil)))
    (is (true? (ip/blocked-ipv4? "127.0.0.1")))))

(deftest ipv4-alternate-notations-test
  (testing "all inet_aton notations normalize to the same unsigned value"
    (doseq [[s expected] [["127.0.0.1" 2130706433]
                          ["2130706433" 2130706433]
                          ["0x7f000001" 2130706433]
                          ["0x7f.0.0.1" 2130706433]
                          ["0x7f.1" 2130706433]
                          ["0177.0.0.1" 2130706433]
                          ["017700000001" 2130706433]
                          ["127.1" 2130706433]
                          ["127.0.1" 2130706433]
                          ["0" 0]
                          ["192.168.001.001" 3232235777]]]
      (is (= expected (ip/parse-ipv4 s)) (str s))
      (is (true? (ip/blocked-ipv4? (ip/parse-ipv4 s))) (str "blocked: " s)))
    (is (= 3735928559 (ip/parse-ipv4 "0xdeadbeef")))
    (is (false? (ip/blocked-ipv4? (ip/parse-ipv4 "0xdeadbeef"))) "222.173.190.239 is public"))

  (testing "malformed IPv4 literals are rejected (nil) and fail closed"
    (doseq [s ["08.0.0.1" "256.1.1.1" "1.2.3.4.5" "0x" "1..2.3" "" "abc.def"]]
      (is (nil? (ip/parse-ipv4 s)) (str "should not parse: " s))
      (is (true? (ip/blocked-ip? s)) (str "fail closed: " s))))

  (testing "format-ipv4 round-trips"
    (is (= "127.0.0.1" (ip/format-ipv4 2130706433)))
    (is (= "255.255.255.255" (ip/format-ipv4 0xffffffff)))))

(deftest ipv4-u32-bounds-test
  (testing "out-of-range integers fail closed without throwing"
    (is (true? (ip/blocked-ip? -1)))
    (is (true? (ip/blocked-ip? 4294967296)))
    (is (true? (ip/blocked-ip? 9223372036854775808N)))
    (is (true? (ip/blocked-ipv4? -1)))
    (is (true? (ip/blocked-ipv4? 4294967296)))
    (is (true? (ip/blocked-ipv4? 9223372036854775808N)))
    (is (true? (ip/blocked-ipv4? 0xffffffff)))
    (is (true? (ip/blocked-ipv4? 2130706433N)) "in-range BigInt still classifies")
    (is (false? (ip/blocked-ipv4? 134744072N)) "8.8.8.8 as BigInt is allowed")))

(deftest ipv6-blocklist-test
  (testing "non-global IPv6 ranges are blocked"
    (doseq [s ["::" "::1" "0:0:0:0:0:0:0:1" "fc00::1" "fd12:3456:789a::1"
               "fe80::1" "fe80::1%eth0" "fe80::1%25eth0" "febf::1"
               "ff02::1" "2001:db8::1" "2001:db8:ffff::1"
               "100::1" "100:0:0:1::1" "2001:10::1" "2001:20::1"
               "2001:2::1" "3fff::1" "5f00::1" "fec0::1"
               "::ffff:0:127.0.0.1" "::ffff:0:169.254.169.254"]]
      (is (true? (ip/blocked-ip? s)) (str "expected blocked: " s)))

    (testing "IPv4-mapped addresses re-check the embedded IPv4"
      (is (true? (ip/blocked-ip? "::ffff:127.0.0.1")))
      (is (true? (ip/blocked-ip? "::ffff:7f00:1")))
      (is (true? (ip/blocked-ip? "[::ffff:10.0.0.1]")))
      (is (true? (ip/blocked-ip? "::ffff:169.254.169.254")))
      (is (false? (ip/blocked-ip? "::ffff:8.8.8.8"))))

    (testing "6to4 is blocked by default; embedded IPv4 extraction works"
      (is (= 2130706433 (ip/ipv6-embedded-ipv4 (ip/parse-ipv6 "2002:7f00:1::"))))
      (is (true? (ip/blocked-ip? "[2002:7f00:1::]")))
      (is (true? (ip/blocked-ip? "2002:0a00:0001::")))
      (is (true? (ip/blocked-ip? "2002:0808:0808::")))
      (is (false? (ip/blocked-ip? "2002:0808:0808::" {:allow-public-transition? true}))))

    (testing "Teredo is blocked by default"
      (is (true? (ip/blocked-ip? "[2001::1]")))
      (is (true? (ip/blocked-ip? "2001:0000:4136:e378:8000:63bf:3fff:fdd2"))))

    (testing "NAT64 well-known /96 re-checks the embedded IPv4 (last 4 bytes)"
      (is (= 2130706433 (ip/ipv6-embedded-ipv4 (ip/parse-ipv6 "64:ff9b::127.0.0.1"))))
      (is (true? (ip/blocked-ip? "64:ff9b::127.0.0.1")))
      (is (true? (ip/blocked-ip? "64:ff9b::7f00:1")))
      (is (false? (ip/blocked-ip? "64:ff9b::8.8.8.8"))))

    (testing "NAT64 local-use /48 uses RFC 6052 bits 48-63 and 72-87 (skips u octet)"
      (is (= 2130706433 (ip/ipv6-embedded-ipv4 (ip/parse-ipv6 "64:ff9b:1:7f00:0:100:808:808"))))
      (is (= 2852039166 (ip/ipv6-embedded-ipv4 (ip/parse-ipv6 "64:ff9b:1:a9fe:a9:fe00:808:808"))))
      (is (= 134744072 (ip/ipv6-embedded-ipv4 (ip/parse-ipv6 "64:ff9b:1:808:8:800:808:808"))))
      (is (true? (ip/blocked-ip? "64:ff9b:1:7f00:0:100:808:808")))
      (is (true? (ip/blocked-ip? "64:ff9b:1:a9fe:a9:fe00:808:808")))
      (is (false? (ip/blocked-ip? "64:ff9b:1:808:8:800:808:808"))))

    (testing "IPv4-translated ::ffff:0:0:0/96 re-checks the low 32 bits"
      (is (= 2130706433 (ip/ipv6-embedded-ipv4 (ip/parse-ipv6 "::ffff:0:127.0.0.1"))))
      (is (true? (ip/blocked-ip? "::ffff:0:127.0.0.1")))
      (is (true? (ip/blocked-ip? "::ffff:0:169.254.169.254")))
      (is (false? (ip/blocked-ip? "::ffff:0:8.8.8.8")))))

  (testing "global unicast IPv6 addresses are allowed"
    (doseq [s ["2606:4700:4700::1111" "2001:4860:4860::8888" "2a00:1450:4001:81b::200e"
               "2001:db9::1"]]
      (is (false? (ip/blocked-ip? s)) (str "expected allowed: " s))))

  (testing "nil and malformed input fail closed"
    (is (true? (ip/blocked-ip? nil)))
    (is (true? (ip/blocked-ip? "not-an-ip")))
    (is (true? (ip/blocked-ip? [1 2 3])))
    (is (true? (ip/blocked-ip? "::1::2")))))

(deftest ipv6-format-test
  (is (= "::" (ip/format-ipv6 (ip/parse-ipv6 "::"))))
  (is (= "::1" (ip/format-ipv6 (ip/parse-ipv6 "0:0:0:0:0:0:0:1"))))
  (is (= "::ffff:7f00:1" (ip/format-ipv6 (ip/parse-ipv6 "::ffff:127.0.0.1"))))
  (is (= "2001:db8::1" (ip/format-ipv6 (ip/parse-ipv6 "2001:0db8:0:0:0:0:0:1")))))

(deftest allow-loopback-test
  (testing "allow-loopback? exempts exactly 127.0.0.1 and ::1"
    (is (false? (ip/blocked-ip? "127.0.0.1" {:allow-loopback? true})))
    (is (false? (ip/blocked-ip? "::1" {:allow-loopback? true})))
    (is (true? (ip/blocked-ip? "127.0.0.2" {:allow-loopback? true})))
    (is (true? (ip/blocked-ip? "10.0.0.1" {:allow-loopback? true})))
    (is (true? (ip/blocked-ip? "::ffff:127.0.0.1" {:allow-loopback? false})))))

(deftest address-bytes-test
  (is (true? (ip/blocked-address-bytes? (ip/address-bytes "127.0.0.1"))))
  (is (false? (ip/blocked-address-bytes? (ip/address-bytes "8.8.8.8"))))
  (is (true? (ip/blocked-address-bytes? (ip/address-bytes "::1"))))
  (is (true? (ip/blocked-address-bytes? (ip/address-bytes "2002:7f00:1::"))))
  (is (false? (ip/blocked-address-bytes? (ip/address-bytes "2606:4700:4700::1111"))))
  (is (true? (ip/blocked-address-bytes? (byte-array 3))))
  (is (true? (ip/blocked-address-bytes? nil))))

(deftest custom-cidr-policy-test
  (testing "IPv4 literals and CIDR ranges parse and match boundaries"
    (let [c (ip/parse-cidr "192.0.2.10/32")
          net (ip/parse-cidr "10.0.0.0/8")
          lit (ip/parse-cidr "8.8.8.8")]
      (is (= 4 (:version c)))
      (is (true? (ip/cidr-matches-bytes? c (ip/address-bytes "192.0.2.10"))))
      (is (false? (ip/cidr-matches-bytes? c (ip/address-bytes "192.0.2.11"))))
      (is (true? (ip/cidr-matches-bytes? net (ip/address-bytes "10.255.0.1"))))
      (is (false? (ip/cidr-matches-bytes? net (ip/address-bytes "11.0.0.1"))))
      (is (true? (ip/cidr-matches-bytes? lit (ip/address-bytes "8.8.8.8"))))))
  (testing "IPv6 literals and CIDR ranges parse and match"
    (let [c (ip/parse-cidr "2001:db8::/48")
          lit (ip/parse-cidr "2001:db8::1")]
      (is (= 6 (:version c)))
      (is (true? (ip/cidr-matches-bytes? c (ip/address-bytes "2001:db8:0:1::1"))))
      (is (false? (ip/cidr-matches-bytes? c (ip/address-bytes "2001:db8:1::1"))))
      (is (true? (ip/cidr-matches-bytes? lit (ip/address-bytes "2001:db8::1"))))))
  (testing "zero-prefix and full-prefix boundaries"
    (is (true? (ip/cidr-matches-bytes? (ip/parse-cidr "0.0.0.0/0")
                                       (ip/address-bytes "8.8.8.8"))))
    (is (true? (ip/cidr-matches-bytes? (ip/parse-cidr "::/0")
                                       (ip/address-bytes "2606:4700::1")))))
  (testing "invalid CIDR entries fail closed"
    (doseq [s ["not-a-cidr" "" "10.0.0.0/33" "10.0.0.0/-1" "10.0.0.0/abc"
               "10.0.0.0/24/1" "2001:db8::/129" "2001:db8::%eth0/64"
               " 10.0.0.0/8" "10.0.0.0/8 " "999.1.1.1/24" nil 42]]
      (is (nil? (ip/parse-cidr s)) (pr-str s)))))
