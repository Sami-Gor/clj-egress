# clj-egress

<p align="center">
  <img src="docs/assets/clj-egress-logo.png" alt="clj-egress by QR Labs" width="420">
</p>

[![CI](https://github.com/Sami-Gor/clj-egress/actions/workflows/ci.yml/badge.svg)](https://github.com/Sami-Gor/clj-egress/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Sami-Gor/clj-egress?label=release)](https://github.com/Sami-Gor/clj-egress/releases) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) [![Clojars Project](https://img.shields.io/clojars/v/io.github.sami-gor/clj-egress.svg)](https://clojars.org/io.github.sami-gor/clj-egress) [![Sponsor on Ko-fi](https://img.shields.io/badge/Sponsor-Ko--fi-FF5E5B?logo=kofi&logoColor=white)](https://ko-fi.com/skylinelab) [![cljdoc badge](https://cljdoc.org/badge/io.github.sami-gor/clj-egress)](https://cljdoc.org/d/io.github.sami-gor/clj-egress) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Sami-Gor/clj-egress/badge)](https://scorecard.dev/viewer/?uri=github.com/Sami-Gor/clj-egress) [![codecov](https://codecov.io/gh/Sami-Gor/clj-egress/graph/badge.svg)](https://codecov.io/gh/Sami-Gor/clj-egress) [![clj-kondo](https://img.shields.io/badge/linted%20by-clj--kondo-blue)](https://github.com/clj-kondo/clj-kondo)

**Fetch user-supplied links without giving users a shortcut into your private network.**

When your app previews a link, fetches a feed, or follows a URL from a QR code, it’s your server—not the person who supplied the link—that makes the request. Your server may be able to reach things that person can’t, such as a private dashboard or an internal service. A URL can also look harmless at first and then redirect somewhere private. This kind of abuse is called server-side request forgery (SSRF).

clj-egress is a small Clojure/JVM HTTP client for features that need to fetch untrusted links. It checks where each request is going, applies the same checks to every redirect, and limits how long it waits and how much it reads. It supports GET and HEAD by default, with opt-in POST and bounded request bodies; it’s a layer of protection, not a replacement for network-level controls.

## Demo

[![Watch the clj-egress Explanation video on Vimeo](docs/assets/demo-thumbnail.jpg)](https://vimeo.com/1258544098)

## How it works

At connection time, a custom Apache HttpClient 5 DnsResolver validates every address returned for a hostname. The client connects using those same validated addresses rather than resolving the name again. That prevents a DNS answer from changing between the safety check and the connection. A connection-factory wrapper also validates the connected socket's peer address before any request bytes (including request bodies) are written, and the response handler re-checks the peer before processing the response. Authorization, Cookie, and Proxy-Authorization are removed when a redirect crosses origins.

![A naive client resolves twice and can be redirected to 127.0.0.1; clj-egress resolves once per hop](docs/assets/1-dns-rebinding.svg)

*One lookup per hop, so the address can't change between check and connect.*

![Each hop parses the URL, gates IP literals, validates DNS answers, checks the peer and caps the body](docs/assets/2-request-checks.svg)

*A failed check stops the request with a structured error.*

![Each redirect is validated, sensitive headers are stripped across origins, and the next hop is checked again](docs/assets/3-redirects.svg)

*Redirects get the same checks as the first request.*

See [docs/attack-walkthrough.md](docs/attack-walkthrough.md) for step-by-step SSRF attack scenarios and the exact fail-closed results.

**Project:** Public source at https://github.com/Sami-Gor/clj-egress.
**Artifact:** `io.github.sami-gor/clj-egress` · **Root namespace:** `qrsl.ssrf` · **Runtime:** Clojure 1.12.8, Java 17+ (virtual threads on JDK 21+; bounded daemon-thread fallback on JDK 17–20), Apache HttpClient 5.6.6.

---

## Quick start

### Add the dependency

`clj-egress` is published on Clojars as `io.github.sami-gor/clj-egress` `0.2.0`.

deps.edn:

```clojure
{:deps {io.github.sami-gor/clj-egress {:mvn/version "0.2.0"}}}
```

Leiningen/Boot:

```clojure
[io.github.sami-gor/clj-egress "0.2.0"]
```

To build from source instead, see [Building and packaging](#building-and-packaging).

### Use it

```clojure
(require '[qrsl.ssrf.core :as ssrf])

(def client (ssrf/make-client {:budget-ms 3000}))

(try
  ;; Fetch with a bounded body
  (ssrf/request client "https://example.com/")
  ;; {:ok? true
  ;;  :status 200
  ;;  :final-url "https://example.com/"
  ;;  :hops [{:url "https://example.com/" :status 200 :method "GET"
  ;;          :peer-ip "172.66.147.243" :truncated? false}]
  ;;  :headers {"content-type" "text/html" ...}
  ;;  :body "<!doctype html>..."
  ;;  :truncated? false}

  ;; Resolve a URL to its final destination (HEAD, GET fallback on 405/501, no body)
  (ssrf/resolve-redirects client "https://example.com/")

  ;; A blocked destination is a structured failure, not an exception
  (ssrf/request client "http://169.254.169.254/latest/meta-data/")
  ;; {:ok? false
  ;;  :error {:code :ssrf/blocked-ip
  ;;          :message "blocked non-public destination 169.254.169.254"
  ;;          :address "169.254.169.254" :hop 1 :url "..." :host "169.254.169.254"}
  ;;  :hops [{:url "..." :status nil :method "GET" :blocked true}]
  ;;  :final-url "..."}
  (finally
    (ssrf/close! client)))
```

### SLF4J logging

`clj-egress` does not declare or bundle an SLF4J binding. It uses SLF4J only
through Apache HttpClient 5.6.6, which contributes `slf4j-api` 1.7.36 as a
transitive dependency; the published POM's direct runtime dependencies are
only `org.clojure/clojure` and
`org.apache.httpcomponents.client5/httpclient5`. This repository's `:test`
alias includes `org.slf4j/slf4j-nop` 1.7.36 only for tests.

Without a binding, requests still work and SLF4J falls back to its
no-operation logger, but SLF4J 1.7 prints
`Failed to load class "org.slf4j.impl.StaticLoggerBinder"` once to stderr.
Add a binding in your application to emit or suppress logs (for example
`org.slf4j/slf4j-nop` 1.7.36, `slf4j-simple`, or Logback).

**SLF4J 2.x override evaluation (Apache HttpClient 5.6.6 / httpcore5 5.4.4):
compatible.** Overriding the transitive `slf4j-api` 1.7.36 to
`org.slf4j/slf4j-api` 2.0.19 together with an SLF4J 2.x provider (tested with
`org.slf4j/slf4j-nop` 2.0.19) loads cleanly, emits no binding warning, and
completes a real request. To use SLF4J 2.x in a consumer project, pin both the
API and a 2.x provider, for example:

```clojure
{:deps {org.slf4j/slf4j-api {:mvn/version "2.0.19"}
        org.slf4j/slf4j-nop {:mvn/version "2.0.19"}}}
```

The consumer smoke test `./scripts/check-slf4j.sh` exercises three cases:
no binding (expected warning plus working request), `slf4j-nop` 1.7.36, and
the SLF4J 2.0.19 override with `slf4j-nop` 2.0.19.

---

## Building and packaging

Requires the Clojure CLI and Java 17+ (virtual threads on JDK 21+; bounded daemon-thread fallback on JDK 17–20).

```bash
clojure -T:build clean    # delete target/
clojure -T:build jar      # build target/clj-egress-0.2.0.jar (+ pom.xml)
clojure -T:build install  # install io.github.sami-gor/clj-egress 0.2.0 into ~/.m2
```

`jar` writes the generated POM to
`target/classes/META-INF/maven/io.github.sami-gor/clj-egress/pom.xml` with project URL,
developer, MIT license, and SCM metadata (`https://github.com/Sami-Gor/clj-egress`).
Its only runtime
dependencies are `org.clojure/clojure` and
`org.apache.httpcomponents.client5/httpclient5` (no SLF4J binding is declared
or bundled). The CI workflow at `.github/workflows/ci.yml` runs clj-kondo, the
reflection check, the full test suite, the SLF4J consumer smoke test
(`./scripts/check-slf4j.sh`) and this packaging check on JDK 21 (Temurin).

---

## Why not just...

| Approach | DNS-rebinding / connect-time pinning | Redirect re-validation | IPv6 and alternate-notation handling |
|---|---|---|---|
| **clj-egress** | Resolves once per hop inside the connect-time `DnsResolver`, validates every returned address, and connects using that same resolution; the connected peer is re-checked afterward. | Manual redirect loop validates every target (scheme, host, IP policy, loop/hop limits) before connecting, and strips sensitive headers cross-origin. | Built-in IPv4/IPv6 parser blocks non-global ranges, transition mechanisms, zone IDs, and alternate IPv4 spellings; unparseable input fails closed. |
| **Plain clj-http + blocklist** | A typical pre-request blocklist resolves in application code, then clj-http/Apache HttpClient resolves again to connect; a DNS answer can change in between. Closing that gap requires wiring a custom resolver yourself. | [clj-http follows redirects automatically](https://github.com/dakrone/clj-http/blob/3.x/README.org#redirects) (`{:redirect-strategy :none}` disables this); a blocklist checked only on the first URL does not re-check redirect targets. | Only what your blocklist implements; clj-http provides no built-in SSRF address policy. |
| **java.net.http + manual checks** | JDK 21 `HttpClient` has [no per-client DNS resolver hook](https://docs.oracle.com/en/java/javase/21/docs/api/java.net.http/java/net/http/HttpClient.html); a check-then-send flow resolves separately from the connection unless you also install a JVM-wide [`InetAddressResolverProvider`](https://docs.oracle.com/en/java/javase/21/docs/api/java.net.spi/java/net/spi/InetAddressResolverProvider.html). | The default redirect policy is [`Redirect.NEVER`](https://docs.oracle.com/en/java/javase/21/docs/api/java.net.http/java/net/http/HttpClient.Redirect.html); if you follow redirects yourself, you must validate every `Location` and strip headers when crossing origins. | You implement URL canonicalisation, IP parsing, and the blocklist yourself; `URI`/JVM resolution is not a substitute for explicit IPv6 and alternate-notation checks. |
| **Network egress proxy (e.g. [Smokescreen](https://github.com/stripe/smokescreen))** | The proxy [resolves each requested hostname and checks that it is publicly routable](https://github.com/stripe/smokescreen#readme) before connecting, for all traffic routed through it. | Policy is enforced on each proxied connection attempt; your application still decides which URLs it sends. | Depends on the proxy's IP filtering/ACL configuration; application-level URL parsing still needs to be safe. |

A proxy or egress firewall is **complementary**, not a replacement: network
controls cover all outbound traffic from every runtime, while `clj-egress`
provides an in-process, defense-in-depth layer with bounded reads, redirect
re-validation, and structured fail-closed errors. Use both where possible.

---

## Threats covered

`clj-egress` is one layer of protection for fetching user-supplied links; it
does not make arbitrary URLs safe on its own. Pair it with network-level
controls such as egress firewalls, network segmentation, and least-privilege
credentials. It is designed to close these gaps:

| Threat | Mitigation |
|---|---|
| Direct request to loopback / RFC1918 / metadata IP | IPv4 + IPv6 blocklist checked before any socket opens |
| Alternate IPv4 spellings (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`) | Parsed to canonical IPv4 by the URL parser, then blocked |
| IPv4-mapped IPv6 (`::ffff:127.0.0.1`) | Embedded IPv4 extracted and re-checked |
| 6to4 (`2002::/16`), Teredo (`2001::/32`) | Blocked by default (6to4 may be opted into with `:allow-public-transition?`) |
| NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) | Embedded IPv4 extracted and re-checked |
| IPv6 zone IDs (`fe80::1%25eth0`) | Rejected by the URL parser with `:ssrf/invalid-host` ("IPv6 zone IDs are not supported") |
| DNS rebinding | Host resolved **once per hop** and **every** address validated inside a custom `DnsResolver` at connect time; the connection uses that same resolution (no gap between check and connect) |
| Resolver bypass (`HttpHost.getAddress()` / IP literals) | Connected socket peer IP validated in the connection factory before any request bytes are written (including request bodies), then post-connect peer IP read from `HttpClientContext → EndpointDetails → getRemoteAddress` and re-checked before response processing |
| Redirect to internal target / non-HTTP scheme / loop | Redirects are never handled by HttpClient; manual hop-by-hop loop validates scheme, host and target before connecting |
| Credential leakage on cross-origin redirect | `Authorization`, `Cookie`, `Proxy-Authorization` stripped when scheme/host/port changes |
| Slow or oversized responses | Wall-clock budget, per-hop connect/response timeouts, response-byte cap, request cancellation on expiry, HTTP/1.1 response header-count (200) and line-length (8192-byte) limits |
| Exception leakage | Structured result maps; network/DNS/validation/timeout failures do not throw |

---

## Address policy

### IPv4 (all non-global)

`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`,
`169.254.0.0/16` (link-local / cloud metadata), `172.16.0.0/12`, `192.0.0.0/24`,
`192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`,
`203.0.113.0/24`, `224.0.0.0/4` (multicast), `240.0.0.0/4` (reserved/broadcast).

### IPv6 (all non-global)

`::/96` (covers `::/128`, `::1/128` and deprecated IPv4-compatible addresses),
`fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast),
`100::/64` (discard-only), `2001:db8::/32` (documentation),
`2001:10::/28` and `2001:20::/28` (ORCHID).

Transition mechanisms:

| Prefix | Policy |
|---|---|
| `::ffff:0:0/96` (IPv4-mapped) | Extract embedded IPv4, re-check against IPv4 blocklist |
| `2002::/16` (6to4) | **Blocked by default.** With `:allow-public-transition? true`, extract bytes 2–5 and block if non-global |
| `2001:0000::/32` (Teredo) | **Blocked by default** |
| `64:ff9b::/96` (NAT64 well-known) | Extract last 4 bytes, re-check against IPv4 blocklist |
| `64:ff9b:1::/48` (NAT64 local-use) | Extract last 4 bytes, re-check against IPv4 blocklist |

Anything unparseable, `nil`, or of an unexpected length is **blocked**
(fail closed).

---

## API reference

### `(make-client)` / `(make-client opts)`

| Option | Default | Meaning |
|---|---|---|
| `:resolver` | `InetAddress/getAllByName` | `(fn [host] -> seq of InetAddress or IP-literal strings)`. Called exactly once per hop, at connect time inside the pinning `DnsResolver` |
| `:max-redirects` | `5` | Redirects followed before `:ssrf/too-many-redirects` |
| `:budget-ms` | `5000` | Total wall-clock budget per call |
| `:hop-timeout-ms` | `2000` | Per-hop connect/socket/response timeout |
| `:body-timeout-ms` | `nil` | Maximum time to read the response body after headers arrive; expiry returns `:ssrf/timeout` |
| `:min-body-bytes-per-sec` | `nil` | Minimum average body throughput floor (checked after a 500 ms grace period); slower bodies abort with `:ssrf/timeout` |
| `:as` | `:string` | Response `:body` representation: `:string` (UTF-8 decoded) or `:bytes` (`byte[]`) |
| `:content-types` | `nil` | Optional collection of allowed response media types (case-insensitive, parameters ignored); missing/disallowed returns `:ssrf/content-type-not-allowed` |
| `:idn?` | `false` | Opt-in IDN host normalization (UTS #46 via Java `IDN`, STD3 rules, unassigned code points disallowed) to punycode `xn--...` before RFC 1123 validation, DNS pinning and redirect checks. When false, non-ASCII hosts are rejected. Alias: `:allow-idn?` |
| `:allowed-hosts` | `nil` | Optional collection of allowed hostname patterns. Matches exact hosts or subdomain suffixes, normalized to lowercase ASCII/punycode. A non-empty list restricts allowed hosts. Aliases: `:allow-hosts`, `:allowed-hostnames`, `:host-allowlist` |
| `:blocked-hosts` | `nil` | Optional collection of blocked hostname patterns; same matching/normalization as `:allowed-hosts` and always takes precedence. Aliases: `:block-hosts`, `:deny-hosts`, `:blocked-hostnames`, `:host-blocklist` |
| `:allowed-cidrs` | `nil` | Optional collection of allowed IPv4/IPv6 literals or CIDR ranges (e.g. `"192.0.2.10/32"`, `"2001:db8::/48"`). A non-empty list restricts IPs and explicitly permits matching otherwise blocked private/transition ranges. Aliases: `:allow-cidrs`, `:allowed-networks`, `:allowed-ips`, `:ip-allowlist`, `:cidr-allowlist` |
| `:blocked-cidrs` | `nil` | Optional collection of blocked IPv4/IPv6 literals or CIDR ranges; always takes precedence over allow rules. Aliases: `:block-cidrs`, `:deny-cidrs`, `:blocked-networks`, `:blocked-ips`, `:ip-blocklist`, `:cidr-blocklist` |
| `:max-response-bytes` | `65536` | Body cap; larger bodies are truncated (`:truncated? true`) |
| `:max-request-bytes` | `1048576` (1 MiB) | Hard cap on per-call request bodies (encoded bytes); larger bodies fail with `:ssrf/request-body-too-large`. Can be overridden per call |
| `:allowed-methods` | `#{:get :head}` | Instance-level method allowlist; supported methods are `:get`, `:head`, and `:post`. `:post` must be explicitly enabled for POST requests and request bodies. Cannot be overridden per call |
| `:max-connections` | `16` | Pool size |
| `:executor` | `nil` | Optional caller-owned `java.util.concurrent.Executor`; never shut down by `close!`. When `nil`, uses per-task virtual threads on JDK 21+ or a bounded daemon `ThreadPoolExecutor` on JDK 17+ |
| `:user-agent` | `"qrsl-ssrf/0.1"` | Fallback User-Agent when no explicit `User-Agent` header is supplied |
| `:headers` | `{}` | Default request headers; per-call `:headers` merge over these case-insensitively (per-call wins; duplicate names within one map rejected; forbidden headers rejected) |
| `:follow-redirects?` | `true` | Set false to return the 3xx response as-is, including its bounded body in `request` |
| `:allow-loopback?` | `false` | **Test-only.** Exempts exactly `127.0.0.1` and `::1` |
| `:allow-addresses` | `#{}` | **Test-only.** Set of IP-literal strings exempted from the blocklist |
| `:allow-public-transition?` | `false` | Allow 6to4 with a global embedded IPv4 |

> `:allow-loopback?` and `:allow-addresses` exist only to test against local
> `HttpServer` fixtures. Never enable them from untrusted configuration.

Custom host/CIDR policy options are instance-level only, validated fail-closed
at `make-client` construction, and rejected per call with
`:ssrf/invalid-option`. Block rules always win. A non-empty `:allowed-hosts` or
`:allowed-cidrs` list restricts allowed hosts/addresses; matching
`:allowed-cidrs` entries can explicitly permit otherwise blocked private or
transition ranges (6to4, Teredo, NAT64). Host patterns are normalized to
lowercase ASCII/punycode (consistent with `:idn?`), and host matching applies
to exact hosts and dot-boundary subdomain suffixes on every hop.

### `(request client url-or-opts)` / `(request client url opts)`

Per-call options: `:url`, `:method` (`:get` default, `:head`, or `:post`
when enabled via `:allowed-methods`), `:headers`, `:body` (POST only: string
or `byte[]`), and overrides for `:max-redirects`, `:budget-ms`,
`:max-response-bytes`, `:max-request-bytes`, `:hop-timeout-ms`,
`:body-timeout-ms`, `:min-body-bytes-per-sec`, `:as`, `:content-types`,
`:idn?` (alias `:allow-idn?`), `:follow-redirects?`.
Instance-level options (`:resolver`, `:allow-loopback?`, `:allow-addresses`,
`:allow-public-transition?`, `:allowed-methods`, `:allowed-hosts`,
`:blocked-hosts`, `:allowed-cidrs`, `:blocked-cidrs`, `:max-connections`,
`:executor`, `:user-agent`) are configured on `make-client` only and are
rejected per call with `:ssrf/invalid-option`.

Success: `{:ok? true :status int :final-url string :hops [...] :headers {...} :body string :truncated? bool}`

#### Request bodies and POST

POST is opt-in per client: `:allowed-methods` defaults to `#{:get :head}` and
must include `:post`. Per-call `:body` accepts a `string` (encoded as UTF-8) or
a `byte[]` (copied to an immutable snapshot before any network/DNS work);
streams and all other types fail closed with `:ssrf/invalid-option`. `:body`
on GET/HEAD, on `resolve-redirects`, or without `:post` enabled is rejected;
POST without `:body` and with empty string/`byte[]` are allowed. Bodies larger
than `:max-request-bytes` (default 1 MiB, overridable per call) fail before any
network activity with `:ssrf/request-body-too-large` and include `:limit` and
`:size`.

`Content-Type` is caller-controlled via `:headers` (the client does not infer
one); `Content-Length`/`Transfer-Encoding` remain client-managed (caller
overrides are rejected as `:ssrf/invalid-header`, including `Expect`).
Redirect behavior:

- Same-origin `307`/`308` replay the exact immutable body snapshot with a fresh
  `ByteArrayEntity` per hop.
- `301`/`302`/`303` drop the body and transition to `GET` per `next-method`.
- Cross-origin `307`/`308` with a non-empty body fail closed with
  `:ssrf/redirect-body-refused` (including hop, target URL, and host context)
  before the next hop is requested; empty/no body follows with sensitive
  headers stripped.
- `resolve-redirects` rejects `:body` with `:ssrf/invalid-option`.

#### Header merge semantics

Header names are matched case-insensitively and normalized to lower-case.
Client defaults (`make-client` `:headers`) and per-call `:headers` are
merged: a per-call header overrides a client default with the same name
(case-insensitively), and values are never appended. Case-insensitive
duplicate names within a single supplied map — either client defaults or one
per-call map — are rejected with `:ssrf/invalid-header`. Dropping a client
default header per call is not supported yet (omitting per-call `:headers` or
passing `{}`/`nil` leaves the defaults in place).

Forbidden framing/routing headers (`Host`, `Content-Length`, `Connection`,
`Transfer-Encoding`, `Upgrade`, `Proxy-Connection`, `TE`, `Trailer`,
`Accept-Encoding`, `Expect`) are rejected case-insensitively with
`:ssrf/invalid-header` before any request reaches Apache HttpClient; the
client owns `Accept-Encoding: identity` and `Connection: close`. An explicit
`User-Agent` header (client default or per-call) wins over the `:user-agent`
option, which is only the fallback. On cross-origin redirects, `Authorization`,
`Cookie` and `Proxy-Authorization` — including client default headers — are
stripped.

#### 3xx response bodies

In `request`, a final 3xx response that is returned to the caller — with
`:follow-redirects? false`, a 3xx response without a `Location` header, or a
fragment-only redirect stop — includes a bounded `:body` capped by
`:max-response-bytes` and the per-hop deadline; `:truncated?` (and the hop's
`:truncated?`) is set accurately when the body exceeds the cap. Followed
redirect hops still discard their bodies without reading them.
`resolve-redirects` never returns a `:body` key.

### `(resolve-redirects client url-or-opts)` / `(resolve-redirects client url opts)`

Same as `request` but uses `HEAD` on every hop, retries with `GET` and
discards the body on `405`/`501`, and returns `:status`, `:final-url`, `:hops`,
`:headers` (no `:body`).

### `(with-client [name client-expr] & body)`

`make-client` returns a plain map so callers can keep using map operations.
It does not implement `AutoCloseable`. Use `with-client` instead of `with-open`
to close one client in a `finally` block, even when the body throws.

```clojure
(ssrf/with-client [client (ssrf/make-client {:budget-ms 3000})]
  (ssrf/request client "https://example.com/" {:method :head}))
```

### `(close! client)`

Closes the HTTP client and connection manager. If `clj-egress` created the
default executor, `close!` shuts it down; a caller-supplied `:executor` is
never shut down by `close!` (or `with-client`), so shared application pools
remain usable. Idempotent; returns true.

### Hop shape

```clojure
{:url "https://example.com/a"
 :status 302                  ;; nil when the hop was blocked before connecting
 :method "GET"                ;; method used on this hop
 :peer-ip "93.184.216.34"     ;; executed hops: actual connected peer, from EndpointDetails
 :truncated? false            ;; executed hops: whether the body was truncated
 :blocked true                ;; refused before connecting (literal, DNS, or redirect gate)
 :peer-blocked false}         ;; failed hop attempts: whether the post-connect peer check failed
```

### Error codes

| Code | Meaning |
|---|---|
| `:ssrf/blocked-ip` | IP literal or any DNS answer is blocked by the built-in policy or custom `:blocked-cidrs` / restricted `:allowed-cidrs` |
| `:ssrf/blocked-host` | Hostname is blocked by `:blocked-hosts` or not in a non-empty `:allowed-hosts` allowlist |
| `:ssrf/peer-blocked-ip` | Post-connect peer address failed the blocklist/CIDR policy |
| `:ssrf/dns-failure` | DNS returned empty/unusable answers or failed |
| `:ssrf/invalid-url` | Not a parsable absolute http/https URL, or longer than 8192 characters |
| `:ssrf/unsupported-scheme` | Scheme (initial or redirect `Location`) is not `http`/`https` |
| `:ssrf/credentials-in-url` | URL carries `user:pass@` or `user@` |
| `:ssrf/invalid-host` | Malformed host / IPv6 literal / unbracketed IPv6 |
| `:ssrf/invalid-port` | Port outside 1–65535 or non-numeric |
| `:ssrf/invalid-header` | Invalid header name/value, non-map `:headers`, or caller-supplied client-managed header (e.g. `Host`, `Connection`, `Content-Length`, `Transfer-Encoding`, `TE`, `Accept-Encoding`, `Expect`) |
| `:ssrf/request-body-too-large` | Request `:body` exceeds `:max-request-bytes` (error includes `:limit` and `:size`) |
| `:ssrf/redirect-body-refused` | Cross-origin `307`/`308` would require replaying a non-empty request body (error includes target `:url` and `:host`) |
| `:ssrf/content-type-not-allowed` | Response `Content-Type` is missing or not in the configured `:content-types` allowlist |
| `:ssrf/bad-redirect` | Malformed, empty/whitespace-only, control-character, or over-long (>2048 characters) `Location` |
| `:ssrf/too-many-redirects` | Redirect cap exceeded |
| `:ssrf/redirect-loop` | A URL was revisited |
| `:ssrf/budget-exhausted` | Total budget expired (request cancelled) |
| `:ssrf/timeout` | A single hop timed out before the overall budget |
| `:ssrf/connection-failed` | Connection/response-header parsing error that was not a block/timeout, including HTTP/1.1 header-count or line-length limit violations |

Every error map includes `:code`, `:message`, and `:hop` (1-based). Failures
attributed to a specific hop or URL also include `:url` and `:host`;
`:ssrf/blocked-ip` also includes `:address` when known.

---

## Architecture

```
src/qrsl/ssrf/
  ip.clj      Pure IPv4/IPv6 parsing (alternate IPv4 notations, zone IDs,
              embedded IPv4 extraction) and blocklist. No java.net, no IO.
  url.clj     Strict ASCII http/https URL parser (no trimming; rejects IPv6
              zone IDs and underscore hosts; normalizes RFC 3986 dot-segments),
              canonical host/origin comparison, redirect Location resolution,
              sensitive-header strip.
  client.clj  HttpClient 5 wiring:
                PoolingHttpClientConnectionManagerBuilder.setDnsResolver
                HttpClientBuilder.setConnectionManager
                .disableRedirectHandling / .disableAutomaticRetries
                .disableCookieManagement / .disableContentCompression
                custom DnsResolver (validate all answers, fail closed)
                connection-factory peer check (before any request bytes are written)
                post-connect check via HttpClientContext.getEndpointDetails()
                manual redirect loop (scheme, hop cap, budget, loop detection,
                fragment-only stop, cross-origin header stripping, bounded body reads)
  core.clj    Public API: make-client, with-client, request, resolve-redirects, close!
```

Request flow for one hop:

```
parse/validate URL
  └─ pure literal gate: IP literal → blocklist; hostnames pass through with
     NO DNS lookup (blocked literals never reach DNS or HC5)
       └─ build request (Connection: close, Accept-Encoding: identity,
          connection reuse disabled: one fresh connection per hop)
            └─ HC5 connect: custom DnsResolver resolves ONCE per hop, validates
               every answer, throws UnknownHostException before any socket if
               blocked (this is the only DNS lookup for the hop)
                 └─ connection factory: validate connected socket peer IP
                    before writing any request bytes (including POST bodies)
                      └─ response handler: read peer IP from EndpointDetails,
                         re-check blocklist (post-connect verification)
                           └─ status/Location: final response (bounded body read)
                              or resolve Location → validate → strip headers if
                              cross-origin → next hop until final/limit/loop/budget
```

### Relationship to `url-resolver.js` (QRSL)

The hop/redirect contract mirrors the original QRSL `url-resolver.js`
(HEAD-first resolution with GET fallback on 405/501, 5 redirects, loop
detection, structured non-throwing results, explicit redirect loop), with
these deliberate changes:

- There is no pre-connect DNS lookup. Each hop performs **exactly one DNS
  resolution**, inside the HttpClient `DnsResolver` at connect time (the same
  resolution the socket uses); every returned address is validated. IP
  literals are checked purely before HC5 is invoked. Connection reuse is
  disabled so each hop opens a fresh connection and resolves once; a
  HEAD → GET fallback within the same hop reuses that hop's validated
  addresses.
- Post-connect peer-IP verification is added.
- 6to4, Teredo, NAT64 and the full IPv4 special-purpose list are closed;
  the earlier Node resolver let `2002:7f00:1::`, `2001::1` and `64:ff9b:1::…` pass.
- Default total budget is 5000 ms (configurable).
- Response bodies are capped and can be returned truncated; no unbounded read.
- Connections are cancelled and closed on budget expiry.

---

## Verification

Environment: macOS arm64, OpenJDK 21.0.13, Clojure CLI 1.12.8.1686,
HttpClient 5.6.6 (httpcore5 5.4.4), clj-kondo 2026.12.07.

### Tests

```
$ clojure -M:test

Running tests in #{"test"}

Testing qrsl.ssrf.client-lifecycle-test

Testing qrsl.ssrf.ip-test

Testing qrsl.ssrf.rebinding-test

Testing qrsl.ssrf.ssrf-test

Testing qrsl.ssrf.url-test

Ran 89 tests containing 1700 assertions.
0 failures, 0 errors.
```

The suite includes:

- **`ip_test.clj`** — every IPv4 range boundary, public/allowed samples,
  alternate notations, malformed inputs, IPv6 ranges, IPv4-mapped, 6to4,
  Teredo, NAT64 (well-known and local-use), zone IDs, fail-closed behaviour,
  byte-array classification.
- **`ssrf_test.clj`** — real `com.sun.net.httpserver.HttpServer`: GET/200,
  multi-hop redirects, `max-redirects` cap, `max-response-bytes` truncation,
  cross-origin `Authorization` stripping vs same-origin preservation,
  `budget-ms` enforcement with pool-release / no-leak check, URL validation,
  redirect-to-`javascript:`/loop refusal, `resolve-redirects` HEAD + 405 GET
  fallback, `follow-redirects? false`, 301/302/303/307/308 method transitions,
  per-call option overrides and validation, slow header-drip (`:ssrf/timeout`),
  concurrent same-host outcomes, resolver validation, local `HttpsServer`
  TLS/SNI + hostname verification via a pinned resolver, connection-failure
  totality, and the never-throw boundary after `close!`.
- **`rebinding_test.clj`** — zero HTTP requests observed at a local
  `HttpServer` with an `AtomicLong` request counter (asserted to stay 0),
  single DNS answers resolving to `127.0.0.1`, mixed `[public, 127.0.0.1]`
  answers blocked in one lookup, two-hop DNS rebinding (allowed hostname
  hop 1 → redirect to a hostname resolving to `127.0.0.1`), redirect from an
  allowed host (`::1`, test-only allowlist) to `127.0.0.1`, exact per-hop
  lookup counts (1 for a single hop, 1 per hop across a 3-hop redirect, 1 for
  a HEAD → GET fallback, 0 for IP literals and blocked literals), and direct
  unit coverage of the post-connect peer-IP check.

### Local server counter (exact output)

A local `HttpServer` counts requests with an `AtomicLong`. For every blocked
case below the count stayed at 0 — zero HTTP requests observed. This counter
measures HTTP requests handled by the local test server; it does not by itself
prove that no TCP connection was attempted.

```
Target: local HttpServer on 127.0.0.1: 52865  (counter starts at 0 )
direct 127.0.0.1                                 code=:ssrf/blocked-ip       ok?=false
ipv4-mapped [::ffff:127.0.0.1]                   code=:ssrf/blocked-ip       ok?=false
6to4 [2002:7f00:1::]                             code=:ssrf/blocked-ip       ok?=false
teredo [2001::1]                                 code=:ssrf/blocked-ip       ok?=false
nat64 [64:ff9b::127.0.0.1]                       code=:ssrf/blocked-ip       ok?=false
decimal 2130706433                               code=:ssrf/blocked-ip       ok?=false
hex 0x7f000001                                   code=:ssrf/blocked-ip       ok?=false
octal 0177.0.0.1                                 code=:ssrf/blocked-ip       ok?=false
shorthand 127.1                                  code=:ssrf/blocked-ip       ok?=false
localhost -> 127.0.0.1 (1 lookup)                code=:ssrf/blocked-ip       ok?=false
  resolver call count for the blocked hostname   lookups=1
DNS answer [public, 127.0.0.1] (1 lookup)        code=:ssrf/blocked-ip       ok?=false
  resolver call count for the mixed answer       lookups=1
redirect ::1 (allowed) -> 127.0.0.1              code=:ssrf/blocked-ip       ok?=false
two-hop rebinding hop1.test -> hop2.test -> 127.0.0.1 code=:ssrf/blocked-ip       ok?=false
  lookups per hop                                {"hop1.test" 1, "hop2.test" 1}
local server HTTP requests observed (must be 0): 0
PASS: zero HTTP requests observed by the blocked local server
```

### Static analysis

```
$ clj-kondo --lint src test
linting took 208ms, errors: 0, warnings: 0
```

Reflection check (CI gate):

```
$ clojure -M -e "(set! *warn-on-reflection* true) (require 'qrsl.ssrf.core :reload-all)"
# no reflection warnings
```

### Live smoke test (public HTTPS, real DNS + TLS)

```
$ clojure -M -e '(require (quote [qrsl.ssrf.core :as ssrf])) ... (ssrf/request c "https://example.com/")'
:ok? true :status 200 :final-url https://example.com/
:hops [{:url https://example.com/, :status 200, :method GET, :peer-ip 172.66.147.243, :truncated? false}]
```

---

## Limitations (v0.2)

- **Hostnames are ASCII RFC 1123 by default; IDN is opt-in.** With `:idn?`
  false (default), non-ASCII hosts and non-ASCII paths are rejected
  (`:ssrf/invalid-url` / `:ssrf/invalid-host`) rather than delegated to
  `java.net.URI`/`URL`, whose host handling differs from browsers. With
  `:idn? true` (or `:allow-idn? true`), Unicode hostnames are converted using
  Java IDN (UTS #46-style punycode, STD3 ASCII rules, unassigned code points
  disallowed) to `xn--...` A-labels before RFC 1123 hostname validation, DNS
  resolution, `Host` header generation, origin checks and hop metadata.
  Non-ASCII paths remain rejected; invalid or disallowed IDN labels fail closed
  as `:ssrf/invalid-host`. Leading, empty/consecutive, or trailing dots
  (`example.`, `bücher.example.`) and non-ASCII dot/separator characters
  (e.g., U+3002, U+FF0E, U+FF61) are rejected as `:ssrf/invalid-host` rather
  than silently normalized or ignored.
- **Whitespace is not trimmed.** URL and redirect `Location` inputs are
  validated exactly as provided; leading/trailing spaces and Unicode
  whitespace are rejected (`:ssrf/invalid-url` / `:ssrf/bad-redirect`).
- **Hostnames follow RFC 1123 labels.** Underscores in hostnames are rejected
  (`:ssrf/invalid-host`), matching `java.net.URI.getHost()`; leading/trailing
  hyphens are rejected on every label, and `--` at label positions 3–4 is
  rejected unless the label is a valid `xn--` punycode A-label that round-trips
  through Java IDN (`IDN/toASCII`, STD3 rules, no unassigned code points) and
  stays within 1–63 ASCII octets. Hyphenated labels outside those reserved
  positions remain valid.
- **Paths are dot-segment normalized per RFC 3986.** `.` and `..` segments are
  removed before requests and origin comparison (for example `/a/../b` becomes
  `/b`); fragment-only redirects return the current 3xx response (with its
  bounded body in `request` mode) without another request.
- **Per-call headers merge with client defaults.** Header names are matched
  case-insensitively; per-call values override client defaults without
  appending, and duplicates within one map are rejected. There is no per-call
  mechanism to drop a client default header yet. Forbidden client-managed
  headers are rejected (not dropped) before reaching HttpClient.
- **3xx response bodies in `request` mode.** Final non-followed 3xx responses
  (`:follow-redirects? false`, a 3xx without `Location`, or a fragment-only
  stop) return a bounded `:body` subject to `:max-response-bytes` and the
  per-hop deadline with accurate `:truncated?`; followed redirects discard
  bodies without reading them, and `resolve-redirects` remains bodyless.
- **Methods and request bodies:** GET and HEAD are the default methods; POST
  is opt-in per client via `:allowed-methods` (supported methods: `:get`,
  `:head`, `:post`). Request bodies must be strings (UTF-8) or `byte[]`
  (copied snapshot), capped by `:max-request-bytes` (default 1 MiB); streams,
  multipart/file-upload helpers, and other methods are not supported. POST
  without `:body` or with an empty body is allowed. Redirect handling switches
  `POST` to `GET` and drops the body on `301`/`302`/`303`; same-origin
  `307`/`308` replay the exact body snapshot; cross-origin `307`/`308` with a
  non-empty body fail closed with `:ssrf/redirect-body-refused`; GET and HEAD
  methods remain stable across `301`/`302`/`303`/`307`/`308`, and
  `resolve-redirects` rejects `:body` and applies the GET fallback for
  `405`/`501` only to the current hop.
- **Custom host/CIDR policy hooks.** `:allowed-hosts` / `:blocked-hosts`
  match exact hostnames or dot-boundary subdomain suffixes after lowercase
  ASCII/punycode normalization; `:allowed-cidrs` / `:blocked-cidrs` accept
  IPv4/IPv6 literals and CIDRs. Block rules always win; non-empty allowlists
  restrict allowed hosts/addresses and can explicitly permit otherwise blocked
  private or transition ranges (6to4, Teredo, NAT64). `:allow-loopback?` and
  `:allow-addresses` retain their test-only behavior when no custom block rule
  applies.
- **Header and redirect `Location` hygiene.** Custom header values and response
  `Location` header values containing CR, LF, NUL, or other ASCII controls
  (`0x00`–`0x1F`, `0x7F`) are rejected fail-closed (`:ssrf/invalid-header` /
  `:ssrf/bad-redirect`) without throwing. Caller-supplied framing/routing
  headers managed by the client — `Host`, `Connection`, `Content-Length`,
  `Transfer-Encoding`, `TE`, `Accept-Encoding`, `Expect`, `Upgrade`,
  `Proxy-Connection`, and `Trailer` — are rejected case-insensitively with
  `:ssrf/invalid-header` before the request reaches Apache HttpClient, so
  callers cannot override the client's `Accept-Encoding: identity` or
  `Connection: close`. Empty or whitespace-only `Location` headers fail closed
  with `:ssrf/bad-redirect`; protocol-relative `Location` values resolve
  against the current hop URL and pass through the full scheme, host, IP/CIDR,
  redirect-cap, loop and cross-origin header-stripping checks.
- **URL length caps.** Initial URLs longer than 8192 characters are rejected
  fail-closed with `:ssrf/invalid-url` before regex or IDN normalization.
  Redirect `Location` values longer than 2048 characters fail closed with
  `:ssrf/bad-redirect`.
- **HTTP/1.1 response header limits.** The connection factory configures
  `Http1Config` with `maxHeaderCount` 200 and `maxLineLength` 8192 so hostile
  servers cannot exhaust memory with excessive or oversized response headers.
  Violations fail closed as a structured `:ssrf/connection-failed` error map
  with a clear message (never thrown).
- **No proxy configuration.** No environment/system proxy is used (the HC5
  client is built without `useSystemProperties`).
- **No automatic redirect-following by HC5** and no cookie store or auth
  cache (both disabled).
- **Bodies** are decoded as UTF-8 by default and capped at
  `:max-response-bytes`; use `:as :bytes` for a raw `byte[]`. Header names in
  results are lower-cased; duplicate headers are joined with `", "`.
- **Java 17+** is supported. On JDK 21+, the default `:executor` uses per-task
  virtual threads (`Executors/newVirtualThreadPerTaskExecutor`); on JDK 17–20
  it falls back to a bounded daemon-thread `ThreadPoolExecutor`. Supply
  `:executor` to `make-client` to run hops on a caller-owned
  `java.util.concurrent.Executor`.
- **No cross-hop DNS cache.** Each hop resolves exactly once, inside the
  connect-time `DnsResolver`; there is no pre-connect lookup. Within a single
  hop the validated answer is reused for a HEAD → GET fallback. Inject
  `:resolver` for deterministic tests or a custom DNS path.
- The 6to4 public-embedded-IPv4 opt-in (`:allow-public-transition?`) is
  non-default and should stay off unless a deployment explicitly needs it.
- This is a client-side layer of protection, not a substitute for network
  controls (egress firewall, network segmentation, restricted credentials).
