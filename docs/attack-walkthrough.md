# Attack walkthrough: how `clj-egress` handles SSRF attempts

This document walks through common server-side request forgery (SSRF) payloads
against `clj-egress` v0.1.0 and shows, step by step, where the client stops
them and what result map the caller receives.

`clj-egress` is one layer of protection for fetching user-supplied links. It
does not make arbitrary URLs safe on its own and is not a replacement for
network-level controls such as egress firewalls, network segmentation, and
least-privilege credentials. It supports **GET** and **HEAD** only.

Unless stated otherwise, scenarios use `make-client` defaults:

| Option | Default |
|---|---|
| `:max-redirects` | `5` |
| `:budget-ms` | `5000` |
| `:hop-timeout-ms` | `2000` (absolute per-hop deadline) |
| `:max-response-bytes` | `65536` |
| `:max-connections` | `16` |
| `:follow-redirects?` | `true` |
| `:allow-loopback?` | `false` |
| `:allow-addresses` | `#{}` |
| `:allow-public-transition?` | `false` |

The test-only options `:allow-loopback?` (exempts exactly `127.0.0.1` and
`::1`) and `:allow-addresses` exist only for local test fixtures. Do not enable
them from untrusted configuration.

For a single hop, the request path is:

1. **Parse and validate the URL** (`qrsl.ssrf.url/parse-url`): scheme must be
   `http` or `https`, host/port must be valid, embedded credentials are
   refused, and ASCII-only input is required. Input is validated exactly as
   provided (no trimming); leading/trailing whitespace and Unicode whitespace
   fail with `:ssrf/invalid-url`. Hostnames must be RFC 1123 labels, so
   underscores fail with `:ssrf/invalid-host`. RFC 3986 dot-segments are
   normalized before the URL is used (for example `/a/../b` becomes `/b`).
2. **Pure literal gate** (`check-literal-host`): if the host is an IP literal,
   it is checked against the blocklist before any DNS lookup or HttpClient
   call.
3. **Per-hop DNS resolution at connect time** (custom `DnsResolver`): a
   hostname is resolved **exactly once per hop**; every returned address is
   checked against the blocklist before a socket is opened.
4. **Connection and post-connect peer check**: the connected peer address is
   read from `HttpClientContext → EndpointDetails → getRemoteAddress()` and
   re-checked before the response is processed.
5. **Manual redirect loop**: 301/302/303/307/308 responses are handled by
   `clj-egress` rather than by HttpClient; each `Location` is resolved and
   validated as a new hop. A fragment-only redirect returns the current
   response without another request.
6. **Bounded reads and deadlines**: response bodies are capped at
   `:max-response-bytes`; each hop has an absolute deadline of
   `min(:budget-ms remaining, :hop-timeout-ms)`; HTTP/1.1 parsing is bounded by
   `Http1Config` (100 headers, 8192-byte line).

Every failure returns a structured map such as
`{:ok? false :error {:code :ssrf/blocked-ip …} :hops [...] :final-url …}`;
network, DNS, validation, timeout, option and closed-client failures do not
throw.

---

## Scenario 1: Direct request to loopback, private space, or cloud metadata

**Attacker payload:**

```text
http://169.254.169.254/latest/meta-data/
http://127.0.0.1:8080/admin
http://10.0.0.5/internal
```

**Walkthrough:**

1. `parse-url` accepts the URL as syntactically valid `http`.
2. The host is a canonical IP literal (`169.254.169.254`, `127.0.0.1`,
   `10.0.0.5`). The literal gate checks it against the IPv4 blocklist:
   `169.254.0.0/16` (link-local / metadata), `127.0.0.0/8` (loopback), and
   `10.0.0.0/8` (RFC 1918) are all blocked.
3. The request stops before DNS and before HttpClient is called; no socket is
   opened.

**Result:**

```clojure
{:ok? false
 :error {:code :ssrf/blocked-ip
         :message "blocked non-public destination 169.254.169.254"
         :address "169.254.169.254"
         :hop 1
         :url "http://169.254.169.254/latest/meta-data/"
         :host "169.254.169.254"}
 :hops [{:url "http://169.254.169.254/latest/meta-data/"
         :status nil :method "GET" :blocked true}]
 :final-url "http://169.254.169.254/latest/meta-data/"}
```

The IPv4 policy blocks `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT),
`127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`,
`192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
`198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4` and `240.0.0.0/4`.

*Tests:* `blocked-direct-request-test` (`rebinding_test.clj`),
`ipv4-blocklist-test` (`ip_test.clj`).

---

## Scenario 2: Alternate IPv4 spellings

**Attacker payloads:**

```text
http://2130706433/             ; decimal 127.0.0.1
http://0x7f000001/             ; hex 127.0.0.1
http://0177.0.0.1/             ; octal 127.0.0.1
http://127.1/                  ; shorthand 127.0.0.1
http://127.0.0.1./             ; trailing-dot form
http://0x7f.1/
```

**Walkthrough:**

1. `parse-ipv4` parses decimal, octal (leading `0`), hex (`0x`) and shorthand
   inet_aton forms and normalizes them to a canonical dotted quad.
2. The normalized host (`127.0.0.1`) is checked by the literal gate and is
   blocked with `:ssrf/blocked-ip` before any connection.
3. Malformed numeric forms (for example `08.0.0.1`, `256.1.1.1`,
   `1.2.3.4.5`) are rejected as `:ssrf/invalid-host` rather than treated as
   hostnames.

*Tests:* `ipv4-alternate-notations-test` (`ip_test.clj`),
`blocked-direct-request-test` (`rebinding_test.clj`).

---

## Scenario 3: DNS rebinding and mixed DNS answers

**Attack idea:** a hostname resolves to a public address during one check and
to a private address when the connection is opened, or returns both a public
and a private address in a single DNS answer.

**Payload examples:**

- `http://rebind.test/` where DNS returns `127.0.0.1` (or any blocked address).
- A single DNS answer containing `[93.184.216.34, 127.0.0.1]`.
- Hop 1 is an allowed host that returns `302 Location: http://hop2.test/`,
  where `hop2.test` resolves to `127.0.0.1`.

**Walkthrough:**

1. There is no separate pre-connect lookup. Each hop performs **one DNS
   resolution at connect time**, inside the custom `DnsResolver`.
2. Every address returned by that lookup is checked against the blocklist. If
   **any** address is blocked, the resolver records the blocked address and
   throws `UnknownHostException` before a socket is opened; the caller receives
   `:ssrf/blocked-ip` with the offending `:address`.
3. The socket connects only to the validated addresses; connection reuse is
   disabled so the next hop opens a fresh connection and resolves once. A
   HEAD → GET fallback within the same hop reuses that hop's validated
   resolution.
4. After connecting, the response handler re-checks the actual connected peer
   address from `EndpointDetails.getRemoteAddress()` before processing status
   or body. A mismatch fails with `:ssrf/peer-blocked-ip`.

**Result for a blocked hostname answer:**

```clojure
{:ok? false
 :error {:code :ssrf/blocked-ip
         :message "blocked non-public destination mixed.test -> 127.0.0.1"
         :address "127.0.0.1"
         :hop 1
         :url "http://mixed.test/"
         :host "mixed.test"}}
```

In the local test harness, a real `HttpServer` on `127.0.0.1` counts HTTP
requests with an `AtomicLong`; for direct loopback, mixed-answer, rebinding and
redirect-to-loopback attempts the counter remains 0: **Zero HTTP requests observed (test counter)**. The counter measures HTTP requests handled by the
local test server; it is not a measurement of TCP connection attempts and does
not by itself show that no TCP connection was attempted.

*Tests:* `dns-rebinding-test`, `two-hop-dns-rebinding-test`,
`one-dns-lookup-per-hop-test`, `redirect-to-loopback-test`,
`post-connect-peer-verification-test` (`rebinding_test.clj`).

---

## Scenario 4: IPv6 transition mechanisms

**Attacker payloads:**

```text
http://[::1]/                                  ; loopback
http://[::ffff:127.0.0.1]/                     ; IPv4-mapped
http://[::ffff:0:127.0.0.1]/                   ; IPv4-translated
http://[2002:7f00:1::]/                        ; 6to4 embedding 127.0.0.1
http://[2001::1]/                              ; Teredo
http://[64:ff9b::127.0.0.1]/                   ; NAT64 well-known
http://[64:ff9b:1:7f00:0:100:808:808]/         ; NAT64 local-use (/48, 127.0.0.1)
http://[64:ff9b:1:a9fe:a9:fe00:808:808]/       ; NAT64 local-use (/48, 169.254.169.254)
http://[fe80::1%25eth0]/                       ; zone ID rejected by URL parser
```

**Walkthrough:**

1. IPv6 literals are parsed into 8 groups; bracketed hosts are canonicalized.
   Any `%` zone identifier in a bracketed IPv6 literal is rejected with
   `:ssrf/invalid-host` ("IPv6 zone IDs are not supported") before
   classification.
2. The IPv6 policy blocks `::/96` (covers `::` and `::1`), `fc00::/7` (ULA),
   `fe80::/10` (link-local), `fec0::/10` (deprecated site-local), `ff00::/8`
   (multicast), `100::/64`, `100:0:0:1::/64`, `2001::/23`, `3fff::/20`,
   `5f00::/16`, `2001:db8::/32`, `2001:10::/28` and `2001:20::/28`.
3. Transition prefixes are handled explicitly:
   - **IPv4-mapped** `::ffff:0:0/96` and **IPv4-translated**
     `::ffff:0:0:0/96`: the embedded IPv4 is extracted and re-checked against
     the IPv4 blocklist.
   - **6to4** `2002::/16`: blocked by default. With
     `:allow-public-transition? true`, embedded IPv4 bytes 2–5 are extracted
     and non-global addresses are still blocked (a public-embedded example such
     as `2002:808:808::` is allowed by that opt-in).
   - **Teredo** `2001:0::/32`: blocked by default.
   - **NAT64** `64:ff9b::/96`: last 4 bytes are extracted and re-checked.
     **NAT64 local-use** `64:ff9b:1::/48`: extracted using the RFC 6052 /48
     layout (bits 48–63 and 72–87, skipping the `u` octet at bits 64–71), then
     re-checked against the IPv4 blocklist. For example,
     `64:ff9b:1:7f00:0:100:808:808` maps to `127.0.0.1` and is blocked, while
     `64:ff9b:1:808:8:800:808:808` maps to `8.8.8.8` and is allowed.

*Tests:* `ipv6-blocklist-test` (`ip_test.clj`),
`blocked-direct-request-test` (`rebinding_test.clj`),
`ipv6-zone-id-rejection-test` (`url_test.clj`).

---

## Scenario 5: Redirect to an internal destination or a bad scheme

**Attack idea:** the first URL points at an allowed host, which redirects to an
internal address, a non-HTTP scheme, or a redirect loop.

**Payload examples:**

```text
GET http://allowed.example/redir -> 302 Location: http://127.0.0.1/admin
GET http://allowed.example/redir -> 302 Location: //127.0.0.1/admin
GET http://allowed.example/redir -> 302 Location: javascript:alert(1)
GET http://allowed.example/loop  -> 302 Location: /loop
GET http://allowed.example/page  -> 302 Location: #section   ; returns current response, one hop
```

**Walkthrough:**

1. HttpClient's own redirect handling is disabled. `clj-egress` receives the
   3xx response, reads `Location`, and calls `url/resolve-location`.
2. Relative references are resolved against the current URL: `/path`,
   `../path`, `?query` (RFC 3986 query-only handling keeps the base path),
   `//evil.example/x`, and `//127.0.0.1/x` all resolve to an absolute URL and
   are validated again. Dot-segments in paths are normalized per RFC 3986.
3. Non-`http`/`https` schemes are refused with `:ssrf/unsupported-scheme`;
   malformed, empty or over-long `Location` values (over 2048 characters) fail
   with `:ssrf/bad-redirect`; URLs carrying embedded credentials fail with
   `:ssrf/credentials-in-url`.
4. A redirect to `http://127.0.0.1/…` or `//127.0.0.1/…` fails the next hop's
   literal gate with `:ssrf/blocked-ip` (hop 2) before any socket is opened
   for that hop.
5. Revisiting a URL fails with `:ssrf/redirect-loop`; exceeding
   `:max-redirects` fails with `:ssrf/too-many-redirects`. A redirect whose
   resolved URL equals the current URL apart from the fragment (such as
   `Location: #section`) stops and returns the current response with one hop.

A blocked hop is recorded in `:hops` with `:status nil` and `:blocked true` (or
`:peer-blocked` on a failed attempt):

```clojure
{:ok? false
 :error {:code :ssrf/blocked-ip
         :message "blocked non-public destination 127.0.0.1"
         :address "127.0.0.1"
         :hop 2
         :url "http://127.0.0.1/admin"
         :host "127.0.0.1"}
 :hops [{:url "http://allowed.example/redir" :status 302 :method "GET" :peer-ip "…" :truncated? false}
        {:url "http://127.0.0.1/admin" :status nil :method "GET" :blocked true}]}
```

*Tests:* `redirect-safety-test`, `query-only-location-redirect-test`,
`fragment-only-location-redirect-test`, `multi-hop-redirect-test`,
`max-redirects-test`, `redirect-method-transitions-test` (`ssrf_test.clj`);
`relative-location-forms-test`, `bad-redirect-test`,
`dot-segment-normalization-test` (`url_test.clj`).

---

## Scenario 6: Credential leakage, header smuggling, and method smuggling

**Attack ideas:**

- A cross-origin redirect carries the caller's `Authorization` or `Cookie` to
  another origin.
- A header name with leading/trailing whitespace (`" Host"`,
  `" Authorization"`) slips past a naive blacklist or cross-origin strip.
- A non-GET method is sent by passing something like `:post`.

**Walkthrough:**

1. Caller header names are validated against the RFC 9110 token regex
   (`^[!#$%&'*+\-.^_|~0-9A-Za-z]+$`) and values must be strings. Names with
   whitespace, empty names, and non-string values fail with
   `:ssrf/invalid-header` before any request is built.
2. Framing/routing/compression headers owned by the client (`Host`,
   `Content-Length`, `Connection`, `Transfer-Encoding`, `Upgrade`,
   `Proxy-Connection`, `TE`, `Trailer`, `Accept-Encoding`) are dropped after
   validation; the client sets `Accept-Encoding: identity` and
   `Connection: close`.
3. On a redirect, origins are compared using scheme, effective port (so
   `:80`/`:443` equal the defaults) and canonicalized host (IP hosts compare by
   value). If the origin changes, `Authorization`, `Cookie`, and
   `Proxy-Authorization` are stripped from subsequent hops; same-origin
   redirects keep them.
4. Header names and hosts are lower-cased with `Locale/ROOT`, so a `tr-TR`
   default locale does not turn `AUTHORIZATION` into a different word and
   bypass stripping.
5. Only `GET` and `HEAD` are accepted (`:get`, `:head`, `"GET"`, `"HEAD"`);
   anything else fails with `:ssrf/invalid-method`. Instance-level security
   options (`:resolver`, `:allow-loopback?`, `:allow-addresses`, …) are not
   accepted per call and fail with `:ssrf/invalid-option`.

**Result examples:**

```clojure
;; whitespace-padded header name
{:ok? false :error {:code :ssrf/invalid-header :message "invalid header name or value: [\" Host\" \"evil.example\"]" :hop 1}}

;; unsupported method
{:ok? false :error {:code :ssrf/invalid-method :message "unsupported method: :post" :hop 1}}
```

*Tests:* `cross-origin-authorization-stripping-test`,
`invalid-options-headers-and-methods-test`,
`turkish-locale-client-headers-test` (`ssrf_test.clj`).

---

## Scenario 7: Slowloris, header floods, and oversized responses

**Attack ideas:**

- Send response headers one byte at a time to hold a socket open.
- Send thousands of header lines or a huge header line.
- Send an oversized body, or drip the body slowly.

**Walkthrough:**

1. Each hop has an **absolute** deadline:
   `min(budget remaining, hop start + :hop-timeout-ms)`. A timed wait on the
   request future (`Future.get` with the remaining hop time) cancels the
   in-flight request and future when the deadline expires, so a header-drip
   server returns `:ssrf/timeout` near `:hop-timeout-ms` instead of consuming
   the whole `:budget-ms`.
2. `Http1Config` is configured explicitly with `maxHeaderCount = 100` and
   `maxLineLength = 8192`; excess header lines/length are rejected by the
   HTTP/1.1 parser.
3. Response bodies are read through a bounded reader capped at
   `:max-response-bytes` (default 65536). Larger bodies are truncated and the
   result carries `:truncated? true`; a body read that hits the hop deadline
   returns `:ssrf/timeout` (or `:ssrf/budget-exhausted` if the budget was the
   limiting deadline).
4. On cancellation/timeout, the request and future are cancelled and the
   connection is released instead of staying leased.

*Tests:* `slowloris-header-drip-test`, `budget-enforcement-test`,
`max-response-bytes-test` (`ssrf_test.clj`).

---

## Scenario 8: DNS failures, malformed input, and closed clients fail closed

| Situation | Result code |
|---|---|
| Hostname resolves to no usable answers, or resolver throws | `:ssrf/dns-failure` |
| Unsupported scheme (`ftp:`, `javascript:`, `file:`, …) | `:ssrf/unsupported-scheme` |
| Embedded URL credentials (`user:pass@host`) | `:ssrf/credentials-in-url` |
| Malformed host / IPv6 / port | `:ssrf/invalid-host`, `:ssrf/invalid-port`, `:ssrf/invalid-url` |
| Invalid option type/value or non-whitelisted per-call option | `:ssrf/invalid-option` |
| Invalid header name/value | `:ssrf/invalid-header` |
| Method outside GET/HEAD | `:ssrf/invalid-method` |
| Malformed or non-client value | `:ssrf/invalid-client` |
| Calling `request` / `resolve-redirects` after `close!` (or concurrent `close!`) | `:ssrf/client-closed` |
| Budget exhausted | `:ssrf/budget-exhausted` |
| Per-hop deadline exceeded | `:ssrf/timeout` |
| Connection error that is not a block/timeout | `:ssrf/connection-failed` |
| Unexpected internal failure caught by the API boundary | `:ssrf/internal-error` |

All of these return `{:ok? false :error {:code … :message … :hop …}}` rather
than throwing (invalid `make-client` construction options throw a clear
`ex-info` at client creation).

*Tests:* `invalid-options-headers-and-methods-test`, `closed-client-is-total-test`,
`concurrent-close-is-total-test`, `connection-failure-is-total-test`,
`resolver-validation-test` (`ssrf_test.clj`).

---

## What this walkthrough does not cover

- `clj-egress` is a client-side layer of protection and is not a substitute for
  network-level egress controls. Keep egress firewalls, network segmentation,
  and least-privilege credentials in place.
- Documented v0.1.0 limitations apply: URLs are deliberately ASCII-only (IDN /
  punycode and non-ASCII paths are rejected), methods are GET/HEAD only with no
  request bodies, response bodies are decoded as UTF-8 response text, Java 21+
  is required, and no proxy configuration is used.
- The test-only options `:allow-loopback?` and `:allow-addresses` bypass parts
  of the blocklist and should not be enabled in production. The
  `:allow-public-transition?` opt-in allows 6to4 with a global embedded IPv4
  and is non-default.

If you find a bypass or a case where the behavior above does not hold, please
report it privately following [SECURITY.md](../SECURITY.md) rather than opening
a public issue.

## Where these behaviors are tested

The v0.1.0 suite (42 tests / 714 assertions, run with `clojure -M:test`) covers
the scenarios above across:

- `test/qrsl/ssrf/ip_test.clj` — IPv4/IPv6 ranges, alternate notations,
  transition mechanisms, u32 bounds.
- `test/qrsl/ssrf/url_test.clj` — URL parsing, dot-segment normalization,
  whitespace/zone-ID/underscore rejection, relative `Location` forms,
  bad redirects, origin comparison, locale handling.
- `test/qrsl/ssrf/rebinding_test.clj` — direct/rebinding/two-hop blocks,
  zero-HTTP-request counter checks, peer verification.
- `test/qrsl/ssrf/ssrf_test.clj` — redirects (including fragment-only),
  methods, headers, deadlines, body caps, concurrency, TLS/SNI, totality.
