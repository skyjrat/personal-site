#!/usr/bin/env bash
# Export the PRODUCTION D1 database (schema + data) to a timestamped SQL
# dump under backups/ (gitignored). Run before any risky schema change:
#
#   npm run db:export
#
# The dump contains session-token hashes and login/contact-attempt IPs, so keep
# it private — never commit or share it. Requires a wrangler login
# (wrangler whoami) with D1 read access. Deliberately manual: analytics
# loss is tolerable, and an automated backup would just hoard dumps.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p backups
out="backups/personal-site-$(date +%Y%m%d-%H%M%S).sql"
npx wrangler d1 export DB --remote --output "$out" -y
echo "exported production D1 to $out"
