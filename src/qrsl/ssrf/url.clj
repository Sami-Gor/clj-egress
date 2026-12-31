(ns qrsl.ssrf.url
  "Strict, minimal http/https URL validation and redirect resolution.

  This is a fail-closed parser for the subset of URLs an SSRF-safe client needs:
  ASCII-only, no embedded credentials, explicit host/port validation, canonical
  IPv4 (including alternate notations) and IPv6 literals, and origin-aware
  redirect resolution. It never performs IO."
  (:require [clojure.string :as str]
            [qrsl.ssrf.ip :as ip])
  (:import (java.net IDN URI URISyntaxException)
           (java.util Locale)))

(def max-url-length 8192)
(def max-location-length 2048)
(def default-ports {"http" 80 "https" 443})

(def ^:private scheme-re #"^([A-Za-z][A-Za-z0-9+.\-]*):(.*)$")
(def ^:private label-re #"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
(def ^:private numeric-host-re #"^[0-9.xX]+$")
(def ^:private forbidden-chars-re #"[<>\"{}|^`\\]")

(defn- lower-case
  "Locale-independent lower-case (immune to tr-TR dotless-i surprises)."
  ^String [s]
  (.toLowerCase ^String (str s) Locale/ROOT))

(defn- fail [code message]
  {:ok? false :error {:code code :message message}})

(defn- split-authority
  "Split `authority + path/query/fragment` at the first `/`, `?` or `#`."
  [s]
  (loop [i 0]
    (if (>= i (count s))
      [s ""]
      (let [c (.charAt ^String s i)]
        (if (or (= c \/) (= c \?) (= c \#))
          [(subs s 0 i) (subs s i)]
          (recur (inc i)))))))

(defn- parse-port [port-str scheme]
  (cond
    (or (nil? port-str) (empty? port-str)) (get default-ports scheme)
    (not (re-matches #"[0-9]{1,5}" port-str)) nil
    :else
    (let [p (Long/parseLong port-str)]
      (when (and (>= p 1) (<= p 65535))
        (int p)))))

(defn- valid-punycode-label?
  "Verify `label` is a well-formed `xn--` A-label: it must decode to a
  different Unicode label and round-trip through IDN/toASCII with STD3 rules."
  [^String label]
  (try
    (let [unicode (IDN/toUnicode label)
          ascii (IDN/toASCII ^String unicode IDN/USE_STD3_ASCII_RULES)]
      (and (string? unicode)
           (not= unicode label)
           (string? ascii)
           (= label (lower-case ascii))))
    (catch Exception _ false)))

(defn- valid-hostname-label? [label]
  (and (<= 1 (count label) 63)
       (re-matches label-re label)
       (not (str/starts-with? label "-"))
       (not (str/ends-with? label "-"))
       (let [double-hyphen? (and (>= (count label) 4)
                                 (= "--" (subs label 2 4)))]
         (if double-hyphen?
           (and (str/starts-with? label "xn--")
                (valid-punycode-label? label))
           true))))

(defn- normalize-hostname [host]
  (let [h (lower-case host)]
    (when (and (seq h)
               (<= (count h) 253)
               (not (str/includes? h "%"))
               (not (str/includes? h "..")))
      (let [labels (str/split h #"\." -1)]
        (when (every? valid-hostname-label? labels)
          h)))))

(defn- parse-authority [authority scheme]
  (cond
    (str/starts-with? authority "[")
    (let [close (str/index-of authority "]")]
      (if-not close
        {:error {:code :ssrf/invalid-host :message "unterminated IPv6 literal"}}
        (let [host-raw (subs authority 1 close)
              after (subs authority (inc close))]
          (if (str/includes? host-raw "%")
            {:error {:code :ssrf/invalid-host
                     :message "IPv6 zone IDs are not supported"}}
            (let [groups (ip/parse-ipv6 host-raw)]
              (cond
                (nil? groups)
                {:error {:code :ssrf/invalid-host :message "invalid IPv6 literal"}}

                (and (seq after) (not (str/starts-with? after ":")))
                {:error {:code :ssrf/invalid-host :message "invalid authority after IPv6 literal"}}

                :else
                (let [port-str (when (str/starts-with? after ":") (subs after 1))
                      port (parse-port port-str scheme)]
                  (if (nil? port)
                    {:error {:code :ssrf/invalid-port :message "invalid port"}}
                    {:host (ip/format-ipv6 groups)
                     :port port
                     :ipv6? true
                     :ip {:version 6 :groups groups}}))))))))

    ;; Reject unbracketed IPv6 and any authority with more than one colon.
    (> (count (filter #(= % \:) authority)) 1)
    {:error {:code :ssrf/invalid-host :message "unbracketed IPv6 literal or multiple colons"}}

    :else
    (let [i (str/index-of authority ":")
          host-raw (if i (subs authority 0 i) authority)
          port-str (when i (subs authority (inc i)))
          port (parse-port port-str scheme)]
      (cond
        (nil? port)
        {:error {:code :ssrf/invalid-port :message "invalid port"}}

        (empty? host-raw)
        {:error {:code :ssrf/invalid-host :message "missing host"}}

        :else
        (let [v4 (ip/parse-ipv4 host-raw)]
          (cond
            v4 {:host (ip/format-ipv4 v4)
                :port port
                :ipv6? false
                :ip {:version 4 :value v4}}

            (re-matches numeric-host-re (lower-case host-raw))
            {:error {:code :ssrf/invalid-host :message "invalid IPv4 literal"}}

            :else
            (if-let [h (normalize-hostname host-raw)]
              {:host h :port port :ipv6? false :ip nil}
              {:error {:code :ssrf/invalid-host :message "invalid hostname"}})))))))

(defn- remove-last-segment
  "Remove the last segment and its preceding slash (if any) from `out`."
  [out]
  (if-let [i (str/last-index-of out "/")]
    (subs out 0 i)
    ""))

(defn- remove-dot-segments
  "Remove `.` and `..` path segments per RFC 3986 section 5.2.4."
  [path]
  (loop [in path
         out ""]
    (cond
      (str/starts-with? in "../") (recur (subs in 3) out)
      (str/starts-with? in "./") (recur (subs in 2) out)
      (str/starts-with? in "/./") (recur (subs in 2) out)
      (= in "/.") (recur "/" out)
      (str/starts-with? in "/../") (recur (subs in 3) (remove-last-segment out))
      (= in "/..") (recur "/" (remove-last-segment out))
      (= in ".") out
      (= in "..") out
      (empty? in) out
      :else
      (let [start (if (str/starts-with? in "/") 1 0)
            next-slash (str/index-of in "/" start)
            end (if next-slash next-slash (count in))
            segment (subs in 0 end)]
        (recur (subs in end) (str out segment))))))

(defn check-url-length
  "Validate raw initial URL length before any regex or IDN normalization.
  Returns nil when `raw` is a non-empty string within `max-url-length`,
  otherwise a structured `:ssrf/invalid-url` failure."
  [raw]
  (cond
    (not (string? raw))
    (fail :ssrf/invalid-url "URL must be a string")

    (empty? raw)
    (fail :ssrf/invalid-url "URL is empty")

    (> (count raw) max-url-length)
    (fail :ssrf/invalid-url (str "URL is too long (maximum " max-url-length " characters)"))

    :else nil))

(defn parse-url
  "Parse and validate an absolute http/https URL.

  Returns `{:ok? true :url {…}}` or
  `{:ok? false :error {:code :ssrf/… :message \"…\"}}`.

  The `:url` map contains:
    :scheme   \"http\" or \"https\"
    :host     canonical lowercase host (IPv4 dotted quad, compressed IPv6, or
              normalized hostname without a trailing dot)
    :port     effective port (explicit or scheme default)
    :ip       nil, {:version 4 :value n} or {:version 6 :groups [...]}
    :ipv6?    true when the host is an IPv6 literal
    :path     always starts with \"/\"
    :query    raw query string without \"?\" or nil
    :fragment raw fragment without \"#\" or nil
    :href     normalized URL without fragment
    :origin   [scheme host port]
    :uri      java.net.URI of the normalized URL (including fragment)"
  [raw]
  (if-let [length-error (check-url-length raw)]
    length-error
    (let [s raw]
      (cond
        (not (re-matches #"[\x21-\x7e]+" s))
        (fail :ssrf/invalid-url "URL contains whitespace, control, or non-ASCII characters")

        (re-find forbidden-chars-re s)
        (fail :ssrf/invalid-url "URL contains forbidden characters")

        :else
        (if-let [[_ raw-scheme after-scheme] (re-matches scheme-re s)]
          (let [scheme (lower-case raw-scheme)]
            (cond
              (not (contains? default-ports scheme))
              (fail :ssrf/unsupported-scheme (str "unsupported scheme " scheme ":"))

              (not (str/starts-with? after-scheme "//"))
              (fail :ssrf/invalid-url "http(s) URL must include //authority")

              :else
              (let [[authority tail] (split-authority (subs after-scheme 2))]
                (cond
                  (empty? authority)
                  (fail :ssrf/invalid-host "missing host")

                  (str/includes? authority "@")
                  (fail :ssrf/credentials-in-url "URL carries embedded credentials")

                  :else
                  (let [hp (parse-authority authority scheme)]
                    (if-let [err (:error hp)]
                      (fail (:code err) (:message err))
                      (let [{:keys [host port ipv6? ip]} hp
                            [before-frag fragment] (let [i (str/index-of tail "#")]
                                                     (if i
                                                       [(subs tail 0 i) (subs tail (inc i))]
                                                       [tail nil]))
                            [path query] (let [i (str/index-of before-frag "?")]
                                           (if i
                                             [(subs before-frag 0 i) (subs before-frag (inc i))]
                                             [before-frag nil]))
                            path (remove-dot-segments (if (empty? path) "/" path))
                            host-part (if ipv6? (str "[" host "]") host)
                            default-port? (= port (get default-ports scheme))
                            href (str scheme "://" host-part
                                      (when-not default-port? (str ":" port))
                                      path
                                      (when (some? query) (str "?" query)))
                            full (str href (when (some? fragment) (str "#" fragment)))
                            uri (try (URI. full) (catch URISyntaxException _ nil))]
                        (if (nil? uri)
                          (fail :ssrf/invalid-url "URL could not be parsed as a URI")
                          {:ok? true
                           :url {:scheme scheme
                                 :host host
                                 :port port
                                 :ip ip
                                 :ipv6? (boolean ipv6?)
                                 :path path
                                 :query query
                                 :fragment fragment
                                 :href href
                                 :origin [scheme host port]
                                 :uri uri}}))))))))
          (fail :ssrf/invalid-url "missing or invalid scheme"))))))

(defn origin
  "Origin vector `[scheme host port]` for a parsed URL."
  [u]
  [(:scheme u) (:host u) (:port u)])

(defn same-origin?
  "True when two parsed URLs share scheme, effective port and host. IP hosts
  compare by address value, not spelling."
  [a b]
  (and (= (:scheme a) (:scheme b))
       (= (:port a) (:port b))
       (if (and (:ip a) (:ip b))
         (= (:ip a) (:ip b))
         (= (:host a) (:host b)))))

(defn resolve-location
  "Resolve a redirect `Location` header value against `base-url` (a parsed
  URL map). Returns the same shape as `parse-url`: `{:ok? true :url …}` or a
  structured error. Non-http(s) absolute locations are refused."
  [base-url location]
  (cond
    (not (string? location))
    (fail :ssrf/bad-redirect "redirect location is not a string")

    :else
    (let [loc location]
      (cond
        (empty? loc)
        (fail :ssrf/bad-redirect "empty redirect location")

        (> (count loc) max-location-length)
        (fail :ssrf/bad-redirect "redirect location too long")

        (not (re-matches #"[\x21-\x7e]+" loc))
        (fail :ssrf/bad-redirect "redirect location contains invalid characters")

        (re-find forbidden-chars-re loc)
        (fail :ssrf/bad-redirect "redirect location contains forbidden characters")

        :else
        (let [m (re-matches scheme-re loc)]
          (if (and m (not (contains? default-ports (lower-case (nth m 1)))))
            (fail :ssrf/unsupported-scheme
                  (str "redirect to " (lower-case (nth m 1)) ": refused"))
            (cond
              ;; RFC 3986 5.2.2: empty-path query-only reference keeps the base
              ;; path and replaces the base query ("?q" against /a/b -> /a/b?q).
              (str/starts-with? loc "?")
              (let [href (:href base-url)
                    i (str/index-of href "?")
                    base-no-query (if i (subs href 0 i) href)]
                (parse-url (str base-no-query loc)))

              ;; Empty-path fragment-only reference keeps the base path+query.
              (str/starts-with? loc "#")
              (parse-url (str (:href base-url) loc))

              :else
              (try
                (let [resolved (.resolve ^URI (:uri base-url) (URI. loc))]
                  (parse-url (.toString resolved)))
                (catch URISyntaxException _
                  (fail :ssrf/bad-redirect "unparseable redirect location"))))))))))

(def sensitive-headers
  "Headers that must not be forwarded across origins on redirect."
  #{"authorization" "cookie" "proxy-authorization"})

(defn strip-sensitive-headers
  "Remove Authorization, Cookie and Proxy-Authorization from a header map
  (string or keyword keys, compared case-insensitively)."
  [headers]
  (into {}
        (remove (fn [[k _]]
                  (contains? sensitive-headers (lower-case (name k)))))
        headers))
