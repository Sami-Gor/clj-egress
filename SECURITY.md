# Security Policy

`clj-egress` is an SSRF/egress-safety library. We take suspected bypasses
seriously and ask that you report them privately rather than in public issues.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's
**Security** tab and click **“Report a vulnerability”** (GitHub Private
Vulnerability Reporting):

**https://github.com/Sami-Gor/clj-egress/security/advisories/new**

Do **not** open a public GitHub issue, discussion, or pull request for a
suspected vulnerability. Public disclosure before a fix is available puts users
at risk.

### What to include

- Affected version, tag, or commit (`0.2.x` / `main`), and your environment
  (JDK, Clojure, Apache HttpClient 5 version).
- A minimal reproducible payload or code snippet, plus what you expected versus
  what happened.
- The class of issue you suspect, for example:
  - DNS pinning / rebinding (e.g. a resolution that changes between check and
    connect, or a bypass of the custom `DnsResolver`)
  - IP classification (IPv4/IPv6 ranges, alternate notations, zone IDs,
    IPv4-mapped/translated, 6to4, Teredo, NAT64)
  - Redirect handling (scheme or origin checks, loop/hop limits, cross-origin
    header stripping, `Location` resolution)
  - Resource limits or request/response handling that escapes the documented
    contract
- Impact assessment, if you have one (what an attacker could reach or
  exfiltrate).
- Do not include real credentials, tokens, or third-party data.

## Supported versions

| Version | Supported |
|---|---|
| Latest `0.x` release line (currently `0.2.x`) | Yes |
| Older `0.x` releases, snapshots, and commits | No |

Only the latest `0.x` release line receives security fixes. Fixes are developed
on `main` and released in the latest `0.x` version.

## Scope

In scope: vulnerabilities in `qrsl.ssrf.*` that defeat or weaken the library's
stated protections (address blocklist, DNS pinning, pre-write and post-connect
peer checks, redirect policy, header stripping, method/request-body gating and
body replay rules, request/response resource bounds, or total/structured error
handling).

Out of scope:
- Documented limitations in the README (for example IDN hostname support being
  opt-in via `:idn?` / `:allow-idn?`, with `:idn?` defaulting to `false` and
  non-ASCII paths still rejected; GET/HEAD defaults with POST opt-in via
  `:allowed-methods`; string/`byte[]`-only request bodies with no streaming or
  multipart uploads; and no proxy support).
- Vulnerabilities in third-party dependencies (Apache HttpClient 5, Clojure,
  SLF4J). Report those upstream, but tell us if they affect `clj-egress`.
- Findings that rely on the absence of network-level controls that the library
  explicitly says it does not replace. `clj-egress` is a client-side
  defense-in-depth layer, not a substitute for an egress firewall, network
  segmentation, or least-privilege credentials.
- Reports about the example/demo code that do not affect the library.

## Response process and timeframe

- **Acknowledgment target: within 7 days** of your private report.
- We will triage the report, confirm impact and affected versions, and keep you
  updated on remediation progress.
- Fixes are prepared privately and released with a security advisory and
  credit (if you wish) once users have a reasonable opportunity to upgrade.
- Please allow a reasonable coordination window before public disclosure; we
  will agree on a disclosure date with you.

## Safe harbor

We welcome good-faith security research conducted against your own local
instances and test fixtures. Do not test against third-party systems, do not
exfiltrate data, and do not degrade services. We will not pursue legal action
for good-faith research that follows this policy.

## Automated Security Checks

The repository runs these automated checks:

- **OpenSSF Scorecard** (`.github/workflows/scorecard.yml`) scores supply-chain
  practices on pushes to `main`, branch protection changes, and weekly. Results
  are published to the Scorecard API and uploaded to GitHub code scanning.
- **Dependabot** (`.github/dependabot.yml`) checks GitHub Actions versions
  weekly. It does not cover `deps.edn`, which Dependabot cannot read.
- **OSV-Scanner** (`.github/workflows/osv-scanner.yml`) checks the runtime
  dependencies declared in `deps.edn` (via a generated `pom.xml`) against the
  OSV database on pull requests, pushes to `main`, and weekly.
- **clj-kondo** runs in CI (`.github/workflows/ci.yml`) and fails on any lint
  warning or error.
