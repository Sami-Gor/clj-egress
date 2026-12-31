# Contributing to clj-egress

Thanks for helping improve `clj-egress` (`io.github.sami-gor/clj-egress`).

## Requirements

- Java 17+ (virtual threads on JDK 21+; bounded daemon-thread fallback on JDK 17–20; CI runs on JDK 21)
- Clojure CLI (1.12.x)
- `clj-kondo` (for linting)

## Run the checks locally

All commands run from the repository root.

### Tests

```bash
clojure -M:test
```

Expected: all tests pass with 0 failures and 0 errors (the test alias includes
`slf4j-nop` and the Cognitect test runner).

### Lint

```bash
clj-kondo --lint src test --fail-level warning
```

CI fails on any warning or error.

### Reflection check

```bash
clojure -M -e "(set! *warn-on-reflection* true) (require 'qrsl.ssrf.core :reload-all)"
```

There must be no `Reflection warning` output. CI runs this check and fails if
any reflection warning is emitted.

### Local packaging

```bash
clojure -T:build clean
clojure -T:build jar
```

This builds `target/clj-egress-0.2.0.jar` and writes the generated POM
to `target/classes/META-INF/maven/io.github.sami-gor/clj-egress/pom.xml`. To install the
artifact into your local `~/.m2` repository:

```bash
clojure -T:build install
```

## Guidelines

- Keep `qrsl.ssrf.ip` and `qrsl.ssrf.url` pure: no network IO and no
  `java.net`/HTTP client imports in the core namespaces.
- Preserve the security invariants described in `README.md` (single DNS lookup
  per hop inside the custom `DnsResolver`, post-connect peer-IP verification,
  manual redirect loop, cross-origin header stripping, bounded reads, total
  structured results).
- Add or update tests for behaviour changes, especially around address
  classification, redirects, header handling, timeouts, and failure paths.
- Keep changes small and focused; update `CHANGELOG.md` for user-visible
  changes.
- Run the test, lint, and reflection checks before opening a pull request.

## Reporting security issues

Do **not** open a public issue or pull request for a suspected security
vulnerability. Follow [SECURITY.md](SECURITY.md) and use GitHub Private
Vulnerability Reporting:
https://github.com/Sami-Gor/clj-egress/security/advisories/new

## Project layout

- `src/qrsl/ssrf/ip.clj` — pure IPv4/IPv6 parsing and blocklist
- `src/qrsl/ssrf/url.clj` — strict http/https URL parsing and redirect resolution
- `src/qrsl/ssrf/client.clj` — Apache HttpClient 5 wiring and request lifecycle
- `src/qrsl/ssrf/core.clj` — public API (`make-client`, `request`, `resolve-redirects`, `close!`)
- `test/qrsl/ssrf/` — unit, integration, and zero-HTTP-request/rebinding tests
- `build.clj`, `deps.edn` — build and dependency configuration
