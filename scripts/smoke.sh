#!/usr/bin/env bash
# Post-deploy smoke check: hits the live site and fails (exit 1) on the
# first problem. Run by CI after every deploy (against the workers.dev
# URL — see .github/workflows/deploy.yml); run locally against
# wrangler dev with SMOKE_BASE_URL=http://127.0.0.1:8787 ./scripts/smoke.sh,
# or manually against the apex with the default base.
#
# Note: the /track check records one real "/" pageview per run — that's
# the price of proving the pixel works, and it's the only side effect.
#
# Checks retry: a deploy can take a little while to propagate to every
# edge PoP, so a transient non-200 right after `wrangler deploy` returns
# is expected and must not fail the run.
set -u

BASE="${SMOKE_BASE_URL:-https://skyjrat.com}"
HDR="$(mktemp)"; BODY="$(mktemp)"
trap 'rm -f "$HDR" "$BODY"' EXIT

fail() { echo "SMOKE FAIL: $1" >&2; exit 1; }
expect() { # expect <label> <expected-status> <curl args...>
  local label="$1" want="$2"; shift 2
  local got="" attempt
  for attempt in 1 2 3; do
    got="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@")"
    [ "$got" = "$want" ] && break
    sleep 2
  done
  if [ "$got" != "$want" ]; then fail "$label: expected $want, got $got"; fi
  echo "ok: $label -> $got"
}

# 1. Home page: 200, nonce-only CSP, and the body stamped with the same
#    nonce that the CSP header carries. Long retry budget for propagation.
ok=0
for _ in $(seq 1 30); do
  curl -s -D "$HDR" -o "$BODY" --max-time 15 "$BASE/" || true
  nonce="$(grep -i '^content-security-policy:' "$HDR" | sed -E 's/.*nonce-([^'"'"']+).*/\1/' | tr -d '\r' | head -1)"
  if grep -qi '^HTTP/[12].* 200' "$HDR" && [ -n "$nonce" ] \
     && ! grep -qi 'unsafe-inline' "$HDR" \
     && grep -qF "nonce=\"$nonce\"" "$BODY"; then
    ok=1; break
  fi
  sleep 5
done
if [ "$ok" != "1" ]; then
  echo "--- last GET / response ---" >&2
  sed -n '1p' "$HDR" >&2
  grep -i '^content-security-policy:' "$HDR" | head -1 >&2
  fail "GET / did not serve a 200 with a matching CSP nonce after retries"
fi
echo "ok: GET / -> 200 with matching CSP nonce"

# 2. Core routes and status codes.
expect "GET /posts/hello" 200 "$BASE/posts/hello"
expect "GET /sitemap.xml" 200 "$BASE/sitemap.xml"
expect "GET /robots.txt" 200 "$BASE/robots.txt"
expect "GET /no-such-page-smoke" 404 "$BASE/no-such-page-smoke"
expect "GET /admin/login" 200 "$BASE/admin/login"
expect "HEAD /admin/login" 200 -I "$BASE/admin/login"
expect "GET /admin (unauthenticated)" 302 "$BASE/admin"
expect "PUT /" 405 -X PUT "$BASE/"

# 3. Login rejects a wrong password (401, not a 500/503 misconfiguration).
expect "POST /admin/login (wrong password)" 401 \
  -X POST -H 'content-type: application/json' \
  -d '{"password":"__smoke_probe_wrong__"}' "$BASE/admin/login"

# 4. Analytics pixel accepts a POST (records one "/" view — see header).
expect "POST /track" 204 \
  -X POST -H 'content-type: application/json' \
  -d '{"p":"/","r":""}' "$BASE/track"

# 5. www redirect — only meaningful against the real domain.
case "$BASE" in
  *skyjrat.com)
    www="$(curl -s -I --max-time 15 "https://www.skyjrat.com/" | grep -i '^location:' | tr -d '\r' | awk '{print $2}')"
    [ "$www" = "https://skyjrat.com/" ] || fail "www redirect: expected https://skyjrat.com/, got $www"
    echo "ok: www -> $www"
    ;;
esac

echo "SMOKE OK: $BASE"
