(ns qrsl.ssrf.ip
  "Pure IPv4/IPv6 parsing and non-global address classification.

  No network IO and no `java.net` imports live here: every function operates on
  strings, longs, small vectors of 16-bit groups, or byte arrays. The HTTP
  client converts `java.net.InetAddress` values to byte arrays before calling
  into this namespace.

  All functions fail closed: `nil` or unparseable input is treated as blocked."
  (:require [clojure.string :as str])
  (:import (java.math BigInteger)))

(def ^:private max-u32 0xffffffff)

;; ---------------------------------------------------------------------------
;; IPv4 parsing (all inet_aton / WHATWG notations)
;; ---------------------------------------------------------------------------

(defn- parse-v4-part
  "Parse one IPv4 part in decimal, octal (leading 0) or hex (0x) notation.
  Returns a non-negative long or nil."
  [part]
  (cond
    (empty? part) nil

    (re-find #"^0[xX]" part)
    (let [hex (subs part 2)]
      (when (re-matches #"[0-9a-fA-F]+" hex)
        (try (Long/parseLong hex 16) (catch NumberFormatException _ nil))))

    (and (> (count part) 1) (str/starts-with? part "0"))
    (when (re-matches #"[0-7]+" part)
      (try (Long/parseLong part 8) (catch NumberFormatException _ nil)))

    (re-matches #"[0-9]+" part)
    (try (Long/parseLong part 10) (catch NumberFormatException _ nil))

    :else nil))

(defn parse-ipv4
  "Parse an IPv4 address in any inet_aton notation: dotted quad, shorthand
  (`127.1`), single decimal (`2130706433`), octal (`0177.0.0.1`) or hex
  (`0x7f.0.0.1`). Returns an unsigned 32-bit value as a long, or nil."
  [s]
  (when (string? s)
    (let [s (str/trim s)]
      (when (seq s)
        (let [parts (str/split s #"\." -1)
              n (count parts)]
          (when (<= 1 n 4)
            (let [vs (mapv parse-v4-part parts)]
              (when (every? some? vs)
                (let [head (subvec vs 0 (dec n))
                      last-val (peek vs)
                      last-max (case n
                                 1 max-u32
                                 2 0xffffff
                                 3 0xffff
                                 0xff)]
                  (when (and (every? #(<= 0 % 0xff) head)
                             (<= 0 last-val last-max))
                    (case n
                      1 last-val
                      2 (+ (* (nth vs 0) 16777216) last-val)
                      3 (+ (* (nth vs 0) 16777216)
                           (* (nth vs 1) 65536)
                           last-val)
                      4 (+ (* (nth vs 0) 16777216)
                           (* (nth vs 1) 65536)
                           (* (nth vs 2) 256)
                           last-val))))))))))))

(defn format-ipv4
  "Format an unsigned 32-bit long as a dotted quad."
  [n]
  (let [n (long n)]
    (str (bit-and (bit-shift-right n 24) 0xff) "."
         (bit-and (bit-shift-right n 16) 0xff) "."
         (bit-and (bit-shift-right n 8) 0xff) "."
         (bit-and n 0xff))))

;; ---------------------------------------------------------------------------
;; IPv6 parsing / formatting
;; ---------------------------------------------------------------------------

(defn- parse-v6-group [g]
  (when (re-matches #"[0-9a-fA-F]{1,4}" g)
    (Long/parseLong g 16)))

(defn- expand-embedded-ipv4
  "Rewrite a trailing dotted-quad (e.g. `::ffff:127.0.0.1`) into two hex
  groups so the rest of the parser only deals with colon-separated groups.
  Returns nil when the dotted tail is malformed."
  [s]
  (if-not (str/includes? s ".")
    s
    (let [i (str/last-index-of s ":")]
      (when (and i (>= i 0))
        (let [v4 (parse-ipv4 (subs s (inc i)))]
          (when v4
            (str (subs s 0 (inc i))
                 (format "%x:%x"
                         (bit-and (bit-shift-right (long v4) 16) 0xffff)
                         (bit-and (long v4) 0xffff)))))))))

(defn parse-ipv6
  "Parse an IPv6 literal. Brackets (`[::1]`) and zone identifiers
  (`fe80::1%eth0`, `fe80::1%25eth0`) are accepted and stripped.
  Returns a vector of eight 16-bit ints, or nil."
  [s]
  (when (string? s)
    (let [s (str/trim s)
          s (if (and (str/starts-with? s "[") (str/ends-with? s "]"))
              (subs s 1 (dec (count s)))
              s)
          ;; Strip the zone identifier: URL form "%25eth0" or raw "%eth0".
          s (if-let [i (str/index-of s "%")]
              (subs s 0 i)
              s)
          s (expand-embedded-ipv4 s)]
      (when (and s (str/includes? s ":"))
        (let [halves (str/split s #"::" -1)]
          (when (<= 1 (count halves) 2)
            (let [parse-side (fn [side]
                               (if (empty? side)
                                 []
                                 (let [gs (str/split side #":" -1)
                                       vs (mapv parse-v6-group gs)]
                                   (when (every? some? vs) vs))))
                  left (parse-side (nth halves 0))
                  right (when (= 2 (count halves)) (parse-side (nth halves 1)))]
              (when (and left (if (= 2 (count halves)) right true))
                (if (= 1 (count halves))
                  (when (= 8 (count left)) left)
                  (let [zeros (- 8 (count left) (count right))]
                    (when (>= zeros 0)
                      (vec (concat left (repeat zeros 0) right)))))))))))))

(defn format-ipv6
  "Format eight 16-bit groups in RFC 5952 compressed form (longest run of
  two or more zero groups is compressed to `::`)."
  [groups]
  (let [groups (vec groups)
        ;; find the longest run of zeros (at least 2) for compression
        [start len]
        (loop [i 0 cur-start nil cur-len 0 best-start nil best-len 0]
          (if (= i 8)
            (if (and cur-start (> cur-len best-len))
              [cur-start cur-len]
              [best-start best-len])
            (if (zero? (nth groups i))
              (if cur-start
                (recur (inc i) cur-start (inc cur-len) best-start best-len)
                (recur (inc i) i 1 best-start best-len))
              (if (and cur-start (> cur-len best-len))
                (recur (inc i) nil 0 cur-start cur-len)
                (recur (inc i) nil 0 best-start best-len)))))
        compress? (and start (>= len 2))
        hex (fn [g] (Integer/toHexString (int g)))]
    (if compress?
      (str (str/join ":" (map hex (subvec groups 0 start)))
           "::"
           (str/join ":" (map hex (subvec groups (+ start len)))))
      (str/join ":" (map hex groups)))))

(defn groups->bigint
  "Convert eight 16-bit groups into an unsigned 128-bit BigInteger."
  ^BigInteger [groups]
  (reduce (fn [^BigInteger acc g]
            (.or (.shiftLeft acc 16) (BigInteger/valueOf (long g))))
          BigInteger/ZERO
          groups))

;; ---------------------------------------------------------------------------
;; Blocklist
;; ---------------------------------------------------------------------------

(def blocked-ipv4-cidrs
  "All non-global IPv4 ranges (IANA special-purpose registry plus multicast and
  reserved space)."
  ["0.0.0.0/8"          ;; this network
   "10.0.0.0/8"         ;; RFC 1918
   "100.64.0.0/10"      ;; CGNAT (RFC 6598)
   "127.0.0.0/8"        ;; loopback
   "169.254.0.0/16"     ;; link-local / cloud metadata
   "172.16.0.0/12"      ;; RFC 1918
   "192.0.0.0/24"       ;; IETF protocol assignments
   "192.0.2.0/24"       ;; TEST-NET-1
   "192.88.99.0/24"     ;; deprecated 6to4 relay anycast (RFC 7526)
   "192.168.0.0/16"     ;; RFC 1918
   "198.18.0.0/15"      ;; benchmarking
   "198.51.100.0/24"    ;; TEST-NET-2
   "203.0.113.0/24"     ;; TEST-NET-3
   "224.0.0.0/4"        ;; multicast
   "240.0.0.0/4"])      ;; reserved / broadcast

(defn- cidr-v4->range [cidr]
  (let [[ip len-str] (str/split cidr #"/")
        n (parse-ipv4 ip)
        len (Long/parseLong len-str)
        size (bit-shift-left 1 (- 32 len))
        lo (bit-and (long n) (bit-not (dec size)))]
    [lo (+ lo (dec size))]))

(def ^:private blocked-v4-ranges
  (mapv cidr-v4->range blocked-ipv4-cidrs))

(defn- loopback-v4? [n]
  (= (long n) 2130706433)) ; 127.0.0.1 only

(defn- u32?
  "True when `n` is an integer in the unsigned 32-bit IPv4 range."
  [n]
  (and (integer? n) (<= 0 n 0xffffffff)))

(defn blocked-ipv4?
  "True when the unsigned 32-bit IPv4 address `n` is non-global (blocked).
  `nil`, non-integers, negative numbers, values >= 2^32 and BigInts outside
  the u32 range are all treated as blocked (fail closed) without throwing.

  Options:
    :allow-loopback?  when true, exactly 127.0.0.1 is exempt (test-only)."
  ([n] (blocked-ipv4? n {}))
  ([n opts]
   (cond
     (not (u32? n)) true
     (and (:allow-loopback? opts) (loopback-v4? n)) false
     :else (boolean (some (fn [[lo hi]] (<= (long lo) (long n) (long hi)))
                          blocked-v4-ranges)))))

(def ^:private standard-v6-blocked-cidrs
  ["::/96"            ;; IPv4-compatible (deprecated); includes :: and ::1
   "fc00::/7"         ;; unique local
   "fe80::/10"        ;; link-local
   "fec0::/10"        ;; deprecated site-local (RFC 3879)
   "ff00::/8"         ;; multicast
   "100::/64"         ;; discard-only
   "100:0:0:1::/64"   ;; dummy IPv6 prefix (RFC 9780)
   "2001::/23"        ;; IETF protocol assignments (fail closed; includes
                      ;; Teredo 2001::/32, benchmarking 2001:2::/48,
                      ;; ORCHID 2001:10::/28 and ORCHIDv2 2001:20::/28)
   "3fff::/20"        ;; documentation (RFC 9637)
   "5f00::/16"        ;; SRv6 SIDs (RFC 9602)
   "2001:db8::/32"    ;; documentation
   "2001:10::/28"     ;; ORCHID (deprecated; also covered by 2001::/23)
   "2001:20::/28"])   ;; ORCHIDv2 (also covered by 2001::/23)

(def ^:private standard-v6-blocked
  ;; [value-after-shift len]
  (mapv (fn [cidr]
          (let [[prefix len-str] (str/split cidr #"/")
                len (Long/parseLong len-str)
                bi (groups->bigint (parse-ipv6 prefix))]
            [(.shiftRight ^BigInteger bi (- 128 len)) len]))
        standard-v6-blocked-cidrs))

(defn- v6-match? [^BigInteger bi ^BigInteger prefix-shifted len]
  (.equals (.shiftRight bi (- 128 len)) prefix-shifted))

(defn- v6-prefix [cidr]
  (let [[prefix len-str] (str/split cidr #"/")
        len (Long/parseLong len-str)]
    [(.shiftRight ^BigInteger (groups->bigint (parse-ipv6 prefix)) (- 128 len)) len]))

(def ^:private p-mapped (v6-prefix "::ffff:0:0/96"))
(def ^:private p-translated (v6-prefix "::ffff:0:0:0/96"))
(def ^:private p-6to4 (v6-prefix "2002::/16"))
(def ^:private p-teredo (v6-prefix "2001:0::/32"))
(def ^:private p-nat64 (v6-prefix "64:ff9b::/96"))
(def ^:private p-nat64-local (v6-prefix "64:ff9b:1::/48"))
(def ^:private low32 (BigInteger/valueOf 0xffffffff))

(defn- low32-of
  "Low 32 bits of a BigInteger as an unsigned long."
  [^BigInteger bi]
  (.longValue ^BigInteger (.and bi ^BigInteger low32)))

(defn- shift-right-80 ^BigInteger [^BigInteger bi]
  (.shiftRight bi 80))

(defn- local-use-nat64-embedded-ipv4
  "Extract the embedded IPv4 from the NAT64 local-use prefix 64:ff9b:1::/48
  per RFC 6052 section 2.2: bits 48-63 and 72-87 hold the IPv4 address, and
  bits 64-71 are the `u` octet and are skipped. With groups g0..g7 the value
  is (g3 << 16) | ((g4 & 0xff) << 8) | (g5 >>> 8)."
  [groups]
  (let [groups (vec groups)
        g3 (long (nth groups 3))
        g4 (long (nth groups 4))
        g5 (long (nth groups 5))]
    (bit-or (bit-shift-left g3 16)
            (bit-shift-left (bit-and g4 0xff) 8)
            (bit-shift-right g5 8))))

(defn ipv6-embedded-ipv4
  "Extract the embedded IPv4 address (as an unsigned 32-bit long) from an
   IPv4-mapped, IPv4-translated, NAT64, 6to4 or other 128-bit address.
   Returns nil when the address has no well-defined embedded IPv4."
  [groups]
  (let [groups (vec groups)
        ^BigInteger bi (groups->bigint groups)]
    (cond
      (v6-match? bi (first p-mapped) (second p-mapped))
      (low32-of bi)

      (v6-match? bi (first p-translated) (second p-translated))
      (low32-of bi)

      (v6-match? bi (first p-nat64) (second p-nat64))
      (low32-of bi)

      (v6-match? bi (first p-nat64-local) (second p-nat64-local))
      (local-use-nat64-embedded-ipv4 groups)

      (v6-match? bi (first p-6to4) (second p-6to4))
      (low32-of (shift-right-80 bi))

      :else nil)))

(defn- loopback-v6? [groups]
  (and (every? zero? (subvec (vec groups) 0 7))
       (= 1 (nth groups 7))))

(defn blocked-ipv6?
  "True when the 8-group IPv6 address is non-global (blocked).
  Closes the transition-mechanism gaps:

    * IPv4-mapped `::ffff:0:0/96`   -> embedded IPv4 is re-checked
    * IPv4-translated `::ffff:0:0:0/96` -> low 32 bits re-checked
    * 6to4 `2002::/16`              -> blocked by default (RFC 7526);
                                       with `:allow-public-transition? true`
                                       the embedded IPv4 is re-checked
    * Teredo `2001:0::/32`          -> blocked by default
    * NAT64 `64:ff9b::/96` and `64:ff9b:1::/48` -> embedded IPv4 re-checked
                                       (RFC 6052 layout, including the u octet)

  Options:
    :allow-loopback?           when true, ::1 is exempt (test-only)
    :allow-public-transition?  when true, 6to4 with a global embedded IPv4
                               is permitted (default false)"
  ([groups] (blocked-ipv6? groups {}))
  ([groups opts]
   (if-not (and (vector? groups) (= 8 (count groups)) (every? #(and (integer? %) (<= 0 % 0xffff)) groups))
     true
     (let [groups (vec groups)
           ^BigInteger bi (groups->bigint groups)]
       (cond
         (and (:allow-loopback? opts) (loopback-v6? groups)) false

         ;; IPv4-mapped ::ffff:0:0/96
         (v6-match? bi (first p-mapped) (second p-mapped))
         (blocked-ipv4? (low32-of bi) opts)

         ;; IPv4-translated ::ffff:0:0:0/96
         (v6-match? bi (first p-translated) (second p-translated))
         (blocked-ipv4? (low32-of bi) opts)

         ;; NAT64 well-known prefix 64:ff9b::/96
         (v6-match? bi (first p-nat64) (second p-nat64))
         (blocked-ipv4? (low32-of bi) opts)

         ;; NAT64 local-use prefix 64:ff9b:1::/48 (RFC 6052 /48 layout)
         (v6-match? bi (first p-nat64-local) (second p-nat64-local))
         (blocked-ipv4? (local-use-nat64-embedded-ipv4 groups) opts)

         ;; 6to4 2002::/16
         (v6-match? bi (first p-6to4) (second p-6to4))
         (if (:allow-public-transition? opts)
           (blocked-ipv4? (low32-of (shift-right-80 bi)) opts)
           true)

         ;; Teredo 2001:0000::/32
         (v6-match? bi (first p-teredo) (second p-teredo))
         true

         :else
         (boolean (some (fn [[prefix len]] (v6-match? bi prefix len))
                        standard-v6-blocked)))))))

(defn parse-ip
  "Parse an IPv4 or IPv6 literal string. Returns an unsigned 32-bit long for
  IPv4, a vector of eight 16-bit ints for IPv6, or nil."
  [s]
  (when (string? s)
    (if (str/includes? s ":")
      (parse-ipv6 s)
      (parse-ipv4 s))))

(defn blocked-ip?
  "Fail-closed classifier for an IP in string, long (IPv4) or 8-group vector
  (IPv6) form. `nil` and unparseable values are blocked."
  ([x] (blocked-ip? x {}))
  ([x opts]
   (cond
     (nil? x) true
     (string? x) (let [p (parse-ip x)]
                   (if (nil? p)
                     true
                     (if (vector? p)
                       (blocked-ipv6? p opts)
                       (blocked-ipv4? p opts))))
     (vector? x) (blocked-ipv6? x opts)
     (integer? x) (blocked-ipv4? x opts)
     :else true)))

;; ---------------------------------------------------------------------------
;; Byte-array helpers (used by the client for InetAddress values)
;; ---------------------------------------------------------------------------

(defn ipv4->bytes ^bytes [n]
  (let [n (long n)]
    (byte-array [(unchecked-byte (bit-shift-right n 24))
                 (unchecked-byte (bit-shift-right n 16))
                 (unchecked-byte (bit-shift-right n 8))
                 (unchecked-byte n)])))

(defn ipv6->bytes ^bytes [groups]
  (byte-array
   (mapcat (fn [g]
             [(unchecked-byte (bit-shift-right (long g) 8))
              (unchecked-byte (long g))])
           groups)))

(defn address-bytes
  "Convert an IP literal string to a 4- or 16-byte array, or nil."
  ^bytes [s]
  (when-let [p (parse-ip s)]
    (if (vector? p)
      (ipv6->bytes p)
      (ipv4->bytes p))))

(defn blocked-address-bytes?
  "Classify a 4- or 16-byte address array. Any other length (or nil) is
  blocked (fail closed)."
  ([^bytes b] (blocked-address-bytes? b {}))
  ([^bytes b opts]
   (cond
     (nil? b) true
     (= 4 (alength b))
     (let [n (bit-or (bit-shift-left (bit-and (long (aget b 0)) 0xff) 24)
                     (bit-shift-left (bit-and (long (aget b 1)) 0xff) 16)
                     (bit-shift-left (bit-and (long (aget b 2)) 0xff) 8)
                     (bit-and (long (aget b 3)) 0xff))]
       (blocked-ipv4? n opts))
     (= 16 (alength b))
     (let [groups (mapv (fn [i]
                          (bit-or (bit-shift-left (bit-and (long (aget b (* 2 i))) 0xff) 8)
                                  (bit-and (long (aget b (inc (* 2 i)))) 0xff)))
                        (range 8))]
       (blocked-ipv6? groups opts))
     :else true)))

;; ---------------------------------------------------------------------------
;; Custom policy CIDR parsing / matching
;; ---------------------------------------------------------------------------

(defn- cidr-v4-mask ^long [prefix]
  (if (zero? (long prefix))
    0
    (bit-and 0xffffffff (bit-not (dec (bit-shift-left 1 (- 32 (long prefix))))))))

(defn parse-cidr
  "Parse an IPv4/IPv6 address literal or CIDR range (for example
  `\"192.0.2.10/32\"` or `\"2001:db8::/48\"`). Literals without `/` are treated
  as /32 (IPv4) or /128 (IPv6). Returns a map accepted by
  `cidr-matches-bytes?`, or nil when invalid (including zone IDs and
  surrounding whitespace)."
  [s]
  (when (and (string? s)
             (seq s)
             (= s (str/trim s))
             (not (str/includes? s "%")))
    (let [parts (str/split s #"/" -1)]
      (when (<= 1 (count parts) 2)
        (let [addr (nth parts 0)
              len-str (when (= 2 (count parts)) (nth parts 1))
              len (when (or (nil? len-str) (re-matches #"[0-9]{1,3}" len-str))
                    (if len-str (Long/parseLong len-str) nil))
              v6? (str/includes? addr ":")]
          (cond
            (and len-str (nil? len)) nil
            v6?
            (let [groups (parse-ipv6 addr)
                  prefix (if len-str len 128)
                  prefix (int prefix)]
              (when (and groups (<= 0 prefix 128))
                (let [^BigInteger bi (groups->bigint groups)
                      size (- 128 prefix)
                      shifted (if (zero? size)
                                bi
                                (.shiftRight bi (int size)))]
                  {:version 6
                   :prefix prefix
                   :network-shifted shifted})))
            :else
            (let [n (parse-ipv4 addr)
                  prefix (if len-str len 32)
                  prefix (int prefix)]
              (when (and n (<= 0 prefix 32))
                (let [mask (cidr-v4-mask prefix)
                      network (bit-and (long n) mask)]
                  {:version 4
                   :prefix prefix
                   :network (long network)
                   :mask mask})))))))))

(defn cidr-matches-bytes?
  "True when a 4- or 16-byte address lies inside a parsed CIDR map returned by
  `parse-cidr`."
  [cidr ^bytes b]
  (cond
    (or (not (map? cidr)) (nil? b)) false

    (and (= 4 (:version cidr)) (= 4 (alength b)))
    (let [n (bit-or (bit-shift-left (bit-and (long (aget b 0)) 0xff) 24)
                    (bit-shift-left (bit-and (long (aget b 1)) 0xff) 16)
                    (bit-shift-left (bit-and (long (aget b 2)) 0xff) 8)
                    (bit-and (long (aget b 3)) 0xff))]
      (= (bit-and n (long (:mask cidr))) (long (:network cidr))))

    (and (= 6 (:version cidr)) (= 16 (alength b)))
    (let [groups (mapv (fn [i]
                         (bit-or (bit-shift-left (bit-and (long (aget b (* 2 i))) 0xff) 8)
                                 (bit-and (long (aget b (inc (* 2 i)))) 0xff)))
                       (range 8))
          ^BigInteger bi (groups->bigint groups)
          prefix (int (:prefix cidr))]
      (if (zero? prefix)
        true
        (.equals (.shiftRight bi (- 128 prefix))
                 ^BigInteger (:network-shifted cidr))))

    :else false))
