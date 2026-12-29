#!/usr/bin/env bash
# Consumer smoke test for SLF4J behavior:
#   1. no SLF4J binding (SLF4J 1.7 warning, request still succeeds)
#   2. slf4j-nop 1.7.36 binding (no warning, request succeeds)
#   3. slf4j-api 2.0.19 override + slf4j-nop 2.0.19 (no warning, request succeeds)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

smoke="$tmp/smoke.clj"
cat > "$smoke" <<'CLJ'
(require '[qrsl.ssrf.core :as ssrf])
(import '(com.sun.net.httpserver HttpServer HttpHandler HttpExchange))
(let [srv (HttpServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)]
  (.createContext srv "/"
                  (reify HttpHandler
                    (^void handle [_ ^HttpExchange ex]
                      (.sendResponseHeaders ex 200 -1)
                      (.close ex))))
  (.start srv)
  (let [c (ssrf/make-client {:allow-loopback? true :budget-ms 3000 :hop-timeout-ms 1500})
        r (try (ssrf/request c (str "http://127.0.0.1:" (.getPort (.getAddress srv)) "/"))
               (finally (ssrf/close! c)))]
    (.stop srv 0)
    (println "SMOKE_OK" (true? (:ok? r)) (:status r))
    (when-not (and (:ok? r) (= 200 (:status r)))
      (System/exit 1))))
CLJ

cd "$root"

run_smoke() {
  local name="$1"
  local sdeps="$2"
  local out="$tmp/$name.out"
  local err="$tmp/$name.err"
  local rc=0
  if [[ -n "$sdeps" ]]; then
    clojure -Sdeps "$sdeps" -M "$smoke" >"$out" 2>"$err" || rc=$?
  else
    clojure -M "$smoke" >"$out" 2>"$err" || rc=$?
  fi
  if [[ "$rc" -ne 0 ]]; then
    echo "FAIL [$name]: smoke request exited $rc" >&2
    cat "$out" >&2
    cat "$err" >&2
    exit 1
  fi
  if ! grep -q 'SMOKE_OK true 200' "$out"; then
    echo "FAIL [$name]: expected SMOKE_OK true 200" >&2
    cat "$out" >&2
    cat "$err" >&2
    exit 1
  fi
  echo "PASS [$name]: local request returned 200"
}

# 1. Runtime deps only: no SLF4J binding. Request succeeds and SLF4J 1.7
# emits the expected no-provider warning on stderr.
run_smoke "no-binding" ""
if ! grep -Fq 'Failed to load class "org.slf4j.impl.StaticLoggerBinder"' "$tmp/no-binding.err"; then
  echo "FAIL [no-binding]: expected SLF4J StaticLoggerBinder warning on stderr" >&2
  cat "$tmp/no-binding.err" >&2
  exit 1
fi
echo "PASS [no-binding]: expected SLF4J 1.7 no-provider warning observed"

# 2. Test/consumer binding on SLF4J 1.7.36.
slf4j17='{:deps {org.slf4j/slf4j-nop {:mvn/version "1.7.36"}}}'
clojure -Sdeps "$slf4j17" -Stree | grep -q 'org\.slf4j/slf4j-api 1\.7\.36'
run_smoke "slf4j-1.7.36-nop" "$slf4j17"
if grep -q 'SLF4J' "$tmp/slf4j-1.7.36-nop.err"; then
  echo "FAIL [slf4j-1.7.36-nop]: unexpected SLF4J warning on stderr" >&2
  cat "$tmp/slf4j-1.7.36-nop.err" >&2
  exit 1
fi
echo "PASS [slf4j-1.7.36-nop]: no SLF4J warning"

# 3. SLF4J 2.x override against HttpClient 5.6.6.
slf4j2='{:deps {org.slf4j/slf4j-api {:mvn/version "2.0.19"}
                 org.slf4j/slf4j-nop {:mvn/version "2.0.19"}}}'
clojure -Sdeps "$slf4j2" -Stree | grep -q 'org\.slf4j/slf4j-api 2\.0\.19'
run_smoke "slf4j-2.0.19-override" "$slf4j2"
if grep -q 'SLF4J' "$tmp/slf4j-2.0.19-override.err"; then
  echo "FAIL [slf4j-2.0.19-override]: unexpected SLF4J warning on stderr" >&2
  cat "$tmp/slf4j-2.0.19-override.err" >&2
  exit 1
fi
echo "PASS [slf4j-2.0.19-override]: no SLF4J warning (HttpClient 5.6.6 compatible)"

echo "SLF4J consumer smoke test passed"
