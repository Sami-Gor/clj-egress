(ns qrsl.ssrf.core
  "Public API for io.github.sami-gor/clj-egress.

  Usage:

    (require '[qrsl.ssrf.core :as ssrf])

    (ssrf/with-client [client (ssrf/make-client {:budget-ms 3000})]
      (ssrf/request client \"https://example.com/\" {:method :head})
      (ssrf/resolve-redirects client \"https://example.com/\"))

  Every call returns a structured map and never throws for network, DNS,
  validation, option, closed-client or timeout failures. Instance-level
  options (such as `:resolver`, `:allow-loopback?`, `:allow-addresses`) are
  configured on `make-client`; per-call options are limited to the URL,
  method, headers and limits/budget overrides documented on
  `qrsl.ssrf.client/request`."
  (:require [qrsl.ssrf.client :as client]))

(defn make-client
  "Create an SSRF-safe client. See `qrsl.ssrf.client/make-client` for options,
  including an optional caller-owned `:executor` (otherwise a JDK 21+
  virtual-thread executor or JDK 17+ bounded daemon pool is created),
  instance-level custom policies (`:allowed-hosts`, `:blocked-hosts`,
  `:allowed-cidrs`, `:blocked-cidrs`), and request-body controls
  (`:allowed-methods` defaulting to `#{:get :head}`, with opt-in `:post`;
  `:max-request-bytes` defaulting to 1 MiB). Connected socket peers are
  validated before any request bytes are written."
  ([] (client/make-client))
  ([opts] (client/make-client opts)))

(defn close!
  "Close a client created by `make-client`. Idempotent; returns true."
  [client]
  (client/close! client))

(defmacro with-client
  "Bind one client as [name client-expr] and close it on exit, even if
  the body throws. Returns the last body value. Clients are plain maps,
  not AutoCloseable, so use this instead of with-open."
  [bindings & body]
  (when-not (and (vector? bindings) (= 2 (count bindings))
                 (simple-symbol? (first bindings)))
    (throw (IllegalArgumentException. "with-client requires [name client-expr]")))
  (let [[sym init] bindings]
    `(let [~sym ~init]
       (try
         ~@body
         (finally (close! ~sym))))))

(defn request
  "Perform a bounded, SSRF-safe HTTP request.

  `(request client \"https://example.com/\")` or
  `(request client \"https://example.com/\" {:method :head ...})`.
  Body-read protections can be enabled with `:body-timeout-ms` (deadline after
  response headers) and `:min-body-bytes-per-sec` (minimum average throughput
  floor after a short grace period), configured on the client or per call.
  Use `:as :bytes` for a raw `byte[]` body (default `:string`),
  `:content-types` to restrict allowed response media types, and `:idn? true`
  for opt-in UTS #46 IDN punycode host normalization (default rejects
  non-ASCII hosts).
  POST is opt-in on the client via `:allowed-methods` including `:post`.
  Per-call `:body` accepts only a string (UTF-8) or `byte[]` (immutable
  snapshot), capped by `:max-request-bytes`; streams are rejected. Same-origin
  307/308 redirects replay the snapshot, 301/302/303 drop it and switch to GET,
  and cross-origin 307/308 with a non-empty body fail with
  `:ssrf/redirect-body-refused`.
  Returns a structured result map; never throws for network, DNS, validation
  or timeout failures."
  ([client opts-or-url] (client/request client opts-or-url))
  ([client url opts] (client/request client url opts)))

(defn resolve-redirects
  "Resolve a URL to its final destination (HEAD, GET fallback on 405/501)
  without downloading bodies. A per-call `:body` is rejected with
  `:ssrf/invalid-option`. Returns a structured result map."
  ([client opts-or-url] (client/resolve-redirects client opts-or-url))
  ([client url opts] (client/resolve-redirects client url opts)))
