#!/usr/bin/env bash
# Post-deploy smoke check: hits the live site and fails (exit 1) on the
# first problem. Run by CI after every deploy; run locally against
# wrangler dev with SMOKE_BASE_URL=http://127.0.0.1:8787 ./scripts/smoke.sh
#
# Note: the /track check records one real "/" pageview per run — that's
# the price of proving the pixel works, and it's the only side effect.
set -u

BASE="${SMOKE_BASE_URL:-https://skyjrat.com}"
HDR="$(mktemp)"; BODY="$(mktemp)"
trap 'rm -f "$HDR" "$BODY"' EXIT

fail() { echo "SMOKE FAIL: $1" >&2; exit 1; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@"; }
expect() { # expect <label> <expected> <actual>
  if [ "$3" != "$2" ]; then fail "$1: expected $2, got $3"; fi
  echo "ok: $1 -> $3"
}

# 1. Home page: 200, nonce-only CSP, and the body stamped with the same
#    nonce that the CSP header carries. Retry briefly for propagation.
ok=0
for _ in $(seq 1 10); do
  curl -s -D "$HDR" -o "$BODY" --max-time 15 "$BASE/" || true
  nonce="$(grep -i '^content-security-policy:' "$HDR" | sed -E 's/.*nonce-([^'"'"']+).*/\1/' | tr -d '\r' | head -1)"
  if grep -qi '^HTTP/[12].* 200' "$HDR" && [ -n "$nonce" ] \
     && ! grep -qi 'unsafe-inline' "$HDR" \
     && grep -qF "nonce=\"$nonce\"" "$BODY"; then
    ok=1; break
  fi
  sleep 3
done
[ "$ok" = "1" ] || fail "GET / did not serve a 200 with a matching CSP nonce"
echo "ok: GET / -> 200 with matching CSP nonce"

# 2. Core routes and status codes.
expect "GET /posts/hello" 200 "$(code "$BASE/posts/hello")"
expect "GET /sitemap.xml" 200 "$(code "$BASE/sitemap.xml")"
expect "GET /robots.txt" 200 "$(code "$BASE/robots.txt")"
expect "GET /no-such-page-smoke" 404 "$(code "$BASE/no-such-page-smoke")"
expect "GET /admin/login" 200 "$(code "$BASE/admin/login")"
expect "HEAD /admin/login" 200 "$(code -I "$BASE/admin/login")"
expect "GET /admin (unauthenticated)" 302 "$(code "$BASE/admin")"
expect "PUT /" 405 "$(code -X PUT "$BASE/")"

# 3. Login rejects a wrong password (401, not a 500/503 misconfiguration).
expect "POST /admin/login (wrong password)" 401 \
  "$(code -X POST -H 'content-type: application/json' -d '{"password":"__smoke_probe_wrong__"}' "$BASE/admin/login")"

# 4. Analytics pixel accepts a POST (records one "/" view — see header).
expect "POST /track" 204 \
  "$(code -X POST -H 'content-type: application/json' -d '{"p":"/","r":""}' "$BASE/track")"

# 5. www redirect — only meaningful against the real domain.
case "$BASE" in
  *skyjrat.com)
    www="$(curl -s -I --max-time 15 "https://www.skyjrat.com/" | grep -i '^location:' | tr -d '\r' | awk '{print $2}')"
    [ "$www" = "https://skyjrat.com/" ] || fail "www redirect: expected https://skyjrat.com/, got $www"
    echo "ok: www -> $www"
    ;;
esac

echo "SMOKE OK: $BASE"
