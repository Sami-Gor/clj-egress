---
name: Bug report
about: Report a non-security bug or unexpected behaviour
title: "[Bug]: "
labels: bug
assignees: ''
---

<!--
SECURITY REMINDER: Do NOT report suspected security vulnerabilities here.
This includes SSRF bypasses, DNS rebinding, IP classification gaps, redirect
handling issues, or header stripping problems. Report them privately via
GitHub Private Vulnerability Reporting:
https://github.com/Sami-Gor/clj-egress/security/advisories/new
See SECURITY.md for details.
-->

## Description

A clear and concise description of the bug.

## Reproduction

Minimal code or payload that reproduces the issue:

```clojure
;; your repro here
```

## Expected behaviour

What you expected to happen.

## Actual behaviour

What actually happened (include the structured result map or error code, e.g.
`:ssrf/blocked-ip`, if applicable).

## Environment

- `clj-egress` version / commit:
- JDK version:
- Clojure version:
- OS:
- Apache HttpClient 5 version (if known):

## Additional context

Anything else that helps explain the problem (logs with secrets redacted,
related issues, etc.).
