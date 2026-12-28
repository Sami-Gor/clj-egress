# Changelog

All notable changes to `io.github.sami-gor/clj-egress` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.2.0] — Unreleased

### Removed

- Removed the unused `:max-location-length` client option; it was validated and stored but never reached `resolve-location`, so the library advertises no configurable limit (the internal 2048-character redirect `Location` limit remains enforced). Audit ref F-21.

### Security

- Reject IPv6 zone IDs in bracketed literals with `:ssrf/invalid-host` ("IPv6 zone IDs are not supported") instead of stripping them before classification. Audit ref F-32.
- Validate URL and redirect `Location` input without trimming first, so leading/trailing spaces, Unicode whitespace, and over-length inputs fail closed as `:ssrf/invalid-url` / `:ssrf/bad-redirect`. Audit ref F-33.
- Reject underscore (`_`) hostname labels as `:ssrf/invalid-host`, matching RFC 1123 and `java.net.URI.getHost()`. Audit ref F-34.
- Normalize RFC 3986 dot-segments in parsed URL paths and stop fragment-only redirects after returning the current response (one hop). Audit ref F-35.

## [0.1.0] — 2026-12-15

Published to Clojars as `io.github.sami-gor/clj-egress` `0.1.0` on 2026-12-15.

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

### Audit hardening (pre-0.1.0)

- **Address policy:** fixed RFC 6052 NAT64 local-use `64:ff9b:1::/48`
  embedded-IPv4 extraction (bits 48–63 and 72–87, skipping the `u` octet);
  added missing IANA IPv6 special-purpose ranges (`2001::/23`, `3fff::/20`,
  `5f00::/16`, `100:0:0:1::/64`, `fec0::/10`), IPv4-translated
  `::ffff:0:0:0/96`, `192.88.99.0/24`, and fail-closed u32 bounds for
  `blocked-ipv4?` / `blocked-ip?`.
- **Never-throw API boundary:** `request` / `resolve-redirects` return
  structured errors for closed clients, malformed clients/options/headers/
  methods, and saturated `Long/MAX_VALUE` budgets; invalid `make-client`
  options throw clear `ex-info`.
- **Per-call options:** one effective options map threaded through execution;
  per-call whitelist; instance-level security options rejected per call;
  `:max-response-bytes` and `:hop-timeout-ms` honoured.
- **Header and method hygiene:** RFC 9110 token validation for header names and
  string-only values (rejects whitespace-padded names), GET/HEAD method
  allowlist, and `Locale/ROOT` case handling in `client.clj` / `url.clj`.
- **Deadlines and isolation:** absolute per-hop deadline
  (`min(budget, hop-timeout)`) with cancellation, explicit `Http1Config` header
  limits, per-hop blocked-address storage (no shared `blocked-log` race or
  unbounded growth), validated resolvers (`ifn?` / `Function`), and RFC 3986
  query-only/fragment-only `Location` resolution.
- **Packaging and CI:** `LICENSE` shipped at `META-INF/LICENSE` in the JAR;
  SHA-pinned GitHub Actions and pinned Clojure CLI/clj-kondo versions;
  least-privilege `permissions`, `timeout-minutes`, `concurrency`;
  strengthened POM dependency/JAR assertions; 42 tests / 714 assertions.

### Packaging

- `tools.build` tasks in `build.clj`: `clean`, `jar`, `install`
  (`clojure -T:build jar` builds `target/clj-egress-0.1.0.jar` with a
  generated POM carrying MIT license and SCM metadata; SCM tag `v0.1.0`).
- CI workflow at `.github/workflows/ci.yml`: JDK 21 (Temurin), clj-kondo,
  reflection check, full test suite and packaging check.
