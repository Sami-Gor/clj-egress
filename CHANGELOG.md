# Changelog

All notable changes to `net.qrsl/clj-egress` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0-SNAPSHOT] — 2026-12-14

Initial v0.1 of `clj-egress` (root namespace `qrsl.ssrf`), an SSRF-safe HTTP
client for Clojure on the JVM.

### Security invariants

- **Single-lookup HC5 `DnsResolver` pinning (zero TOCTOU):** each hop performs
  exactly one DNS resolution, inside a custom `org.apache.hc.client5.http.DnsResolver`
  attached via `PoolingHttpClientConnectionManagerBuilder.setDnsResolver` and
  wired into `HttpClientBuilder.setConnectionManager`. Every returned address
  is validated against the blocklist; any blocked or empty answer fails closed
  with `UnknownHostException` before a socket opens. There is no pre-connect
  DNS pre-check; blocked IP literals are refused by a pure gate before DNS or
  HttpClient are invoked. Connection reuse is disabled so every hop opens a
  fresh connection and resolves once; a HEAD → GET fallback within a hop
  reuses that hop's validated addresses.
- **Post-connect peer-IP verification (defense in depth):** before reading a
  response, the actual connected peer address is read from
  `HttpClientContext → EndpointDetails → getRemoteAddress()` and re-checked
  against the same blocklist.
- **IPv4/IPv6 + transition-mechanism blocklist:** all non-global IPv4 ranges
  (including CGNAT, link-local/metadata, multicast, reserved, documentation and
  benchmarking ranges), non-global IPv6 (`::/96`, `fc00::/7`, `fe80::/10`,
  `ff00::/8`, documentation/ORCHID/discard), IPv4-mapped IPv6 re-checked via
  embedded IPv4, 6to4 `2002::/16` blocked by default (public embedded IPv4
  opt-in), Teredo `2001:0::/32` blocked, and NAT64 `64:ff9b::/96` and
  `64:ff9b:1::/48` re-checked via embedded IPv4. Alternate IPv4 notations
  (decimal, octal, hex, shorthand) and IPv6 zone IDs are normalized; malformed
  input fails closed.
- **Manual redirect loop:** HTTP client redirect handling is disabled. Each
  `Location` is resolved and validated (http/https only, no embedded
  credentials, loop detection, `max-redirects` cap, total wall-clock
  `budget-ms`), and `Authorization`, `Cookie` and `Proxy-Authorization` are
  stripped on cross-origin redirects.
- **Bounded reads and timeouts:** per-hop connect/socket/response timeouts,
  `max-response-bytes` truncation, `Content-Encoding` compression disabled,
  and request cancellation plus connection release on budget expiry.
- **Total, data-first API:** `request` and `resolve-redirects` return
  structured maps; network, DNS, validation, option, closed-client and
  timeout failures never leak raw Java exceptions. `make-client` creates a
  client (throwing a clear `ex-info` for invalid construction options) and
  `close!` closes it and returns `true` (idempotent).
- **Zero HTTP requests observed (test counter):** 42 tests / 714 assertions,
  including an `HttpServer` with an atomic request counter asserted to remain
  strictly `0` for direct loopback, IPv4-mapped, 6to4, Teredo, NAT64,
  alternate IPv4, DNS-rebinding (single-answer and two-hop) and
  redirect-to-loopback attempts. The counter observes HTTP requests handled by
  the local test server; it does not by itself prove that no TCP connection was
  attempted.

### Packaging

- `tools.build` tasks in `build.clj`: `clean`, `jar`, `install`
  (`clojure -T:build jar` builds `target/clj-egress-0.1.0-SNAPSHOT.jar` with a
  generated POM carrying MIT license and SCM metadata).
- CI workflow at `.github/workflows/ci.yml`: JDK 21 (Temurin), clj-kondo,
  reflection check, full test suite and packaging check.
