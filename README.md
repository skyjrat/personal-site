# Personal Site

**Live:** <https://skyjrat.com> — the Worker is the origin for the custom domain; `www.skyjrat.com` 301-redirects to the apex. Deploys automatically on every push to `main`. The `workers.dev` URL, <https://personal-site.matthewrgamma.workers.dev>, serves the same deployment and is what CI smoke-tests against (GitHub runners get bot-challenged on the custom domain).

A personal website served by one Cloudflare Worker — no framework, no build step, and no runtime dependencies (Wrangler is the only dev dependency):

- `/` — the public site: a static HTML/CSS/JS shell whose Projects and Writing sections are rendered by the Worker from D1
- `/posts/<slug>` — post pages rendered by the Worker from D1 (Markdown bodies, images in R2); `*.html` URLs 301 to the clean form
- `/admin` — a private admin hub behind a password: hashed session cookies, rate-limited login, an analytics dashboard (`/admin/traffic`), a login-audit page (`/admin/logins`) to inspect attempts by IP/location and revoke or block sessions, and CRUD for projects and posts (`/hub` 301-redirects here — the old name)
- `/track` — the analytics pixel (one same-origin POST per home, post, and 404 page load)
- `/contact` — contact form endpoint, sending via Cloudflare Email Sending
- `/feed.xml` and `/sitemap.xml` — generated from published posts on each request
- `/images/<key>` — post images uploaded through the admin panel, stored in R2
- unknown paths — a styled 404 page (tracked, so it doubles as a "people are looking for X" signal)

## Deploy

Pushing to `main` runs the GitHub Action (`.github/workflows/deploy.yml`), which installs dependencies, runs `npm test` (a failure blocks the deploy), deploys via `npm run deploy`, and then smoke-tests the live deployment ([`scripts/smoke.sh`](scripts/smoke.sh)) against the `workers.dev` URL — a smoke-test failure fails the workflow run (the deploy itself has already happened by then). The workflow can also be started manually with `workflow_dispatch`.

```sh
git add -A && git commit -m "changes" && git push
```

> **No cache purge needed after a push.** CSS/JS are stamped with `?v=<commit SHA>` by the Worker (`assetVersion`/`versionAssetUrls` in `src/worker.js`; CI passes `--var ASSET_VERSION:$GITHUB_SHA` via `npm run deploy`), so each deploy's assets are a fresh edge-cache entry — the dashboard Cache Rule's default cache key includes the query string, and versioned responses carry `cache-control: public, max-age=31536000, immutable`. A bare local `npm run deploy` without `ASSET_VERSION` set falls back to `?v=dev`, so always deploy via CI (or set `ASSET_VERSION` yourself) for cache-busting to work.

> **Flatten the `http://www` redirect (one-time, dashboard only).** The Worker 301-redirects `https://www.skyjrat.com/*` to the apex, but Cloudflare's HTTPS rewrite first sends `http://www…` to `https://www…`, making two hops. To send both schemes straight to the apex in one hop, add a **Redirect Rule** (Rules → Redirect Rules, placed first so it runs before the HTTPS rewrite): when the hostname equals `www.skyjrat.com`, redirect to `https://skyjrat.com` followed by the request's path, with the query string preserved. Verify afterwards with `curl -sI http://www.skyjrat.com/posts/hello` — it should return a single `301` to `https://skyjrat.com/posts/hello`.

> **Prerequisites — do these once, before the first deploy that needs them.** The production D1 database and R2 bucket already referenced by `wrangler.jsonc` must exist (deploying does not create them), and the admin password secrets below must be set. Until the three `PW_*` secrets exist, the public site works fine, but new admin logins fail with a 503 (existing sessions are unaffected).

## Run it locally

Use the Node version pinned in `.nvmrc` (currently 26.15.1; `package.json` requires `>=22.19.0`) — `nvm use` in this folder picks it up.

```sh
cp wrangler.dev.example.jsonc wrangler.dev.jsonc   # local-only config (gitignored)
cp .dev.vars.example .dev.vars                     # local-only secrets (gitignored)
npm ci            # install wrangler
npm run db:init   # one-time: create the tables in the local D1 simulation
npm run dev       # start the Worker on http://localhost:8787
```

Notes:

- Everything works locally, including the admin panel — but against **local simulations only**. The gitignored `wrangler.dev.jsonc` uses a fake D1 database id and `remote: false` for both D1 and R2, so local dev never touches production data.
- The local admin password lives in the gitignored `.dev.vars` file — a throwaway password, independent of the production one. The example template ships ready-made `PW_*` values for the local-only password `local-dev-only-change-me`; to use a different local password, regenerate the three values with the one-liner in [Admin panel](#admin-panel) and paste them in.
- The Worker auto-creates the schema on the first database-backed request (individual `IF NOT EXISTS` statements, never `db.batch()`), so `db:init` is just a pre-warm; a fresh local database self-initialises on first use.
- Wipe local data anytime with `rm -rf .wrangler/state/v3/d1` and re-run `npm run db:init`.

## Bindings and secrets

`wrangler.jsonc` declares the bindings (the same names, local-only values, in `wrangler.dev.jsonc`):

| Binding | What it is |
|---|---|
| `ASSETS` | Static assets from `src/assets` |
| `DB` | D1 database `personal-site-content` |
| `IMAGES` | R2 bucket `personal-site-images` |
| `EMAIL` | Cloudflare Email Sending (no destination restriction — the recipient comes from the `EMAIL_TO` secret) |

Secrets are set with `npx wrangler secret put <name>` and are never committed:

| Secret | Purpose |
|---|---|
| `PW_SALT_B64URL`, `PW_ITERATIONS`, `PW_DIGEST_B64URL` | Admin password (PBKDF2-SHA-512) |
| `EMAIL_TO` | Contact-form recipient |

Locally, the same names go in `.dev.vars` instead.

## Admin panel

- Login: <https://skyjrat.com/admin/login> — issues a 30-day `HttpOnly`, `Secure`, `SameSite=Strict` session cookie. Only the SHA-256 hash of the session token is stored in D1 (the raw token never is), so a database dump alone can't be replayed as a cookie. Brute-force rate limiting allows 10 failed attempts per trusted edge IP per 15-minute window; a successful login clears that IP's recorded failures. Only `CF-Connecting-IP` is trusted — client-controlled headers like `x-forwarded-for` are deliberately ignored (without a trusted IP, each request gets its own unguessable rate-limit bucket). Local dev sees the loopback address, so the limiter behaves the same there.
- The password is a PBKDF2-SHA-512 digest delivered as worker secrets (`PW_SALT_B64URL`, `PW_ITERATIONS`, `PW_DIGEST_B64URL`) — never in code and never in git. (History note: an earlier version stored a password hash as a constant in this public repository, so treat any password that was ever committed as compromised and rotate it via the secrets.)
- **What the admin panel shows** — a hub linking to Traffic, Logins, Projects, and Writing. Logins lists the last 100 sign-in attempts (90 days retained) with the IP and the coarse city/country the edge reported, plus live sessions and blocked IPs; from there you can revoke a single session, revoke all of an IP's sessions, or block/unblock an IP — blocking revokes its sessions immediately and returns 403 for the whole admin area (public pages are unaffected). Only `CF-Connecting-IP`, `CF-IPCountry`, and `CF-IPCity` are used; no coordinates are stored. The traffic dashboard shows views over 24-hour (hourly buckets), 7/28/365-day ranges (pure CSS bars with visible values, a peak/average line and axis ticks, plus a visually-hidden data table for screen readers when there are views to show), top pages, referrer buckets, and countries. Stored per page load: the path, the timestamp, a country code from the Cloudflare edge (`-` when the edge provides none), and a reduced referrer bucket (`github`, `search`, `hacker news`, `direct`, …). Never stored: visitor IPs, user agents, cookies, or raw referrer URLs. `/track` only records real pages (`/` and `/posts/<slug>`) — any other claimed path is recorded as a single `/404` bucket (a malformed request with no usable path falls back to `/`). It always answers 204, and sits behind an in-Worker per-IP flood valve (200 per 10 min per isolate) plus a global burst guard that samples ~1-in-10 once more than 2,000 views have been recorded in the previous 10 minutes, so a loud bot can't burn the D1 write quota.

To change the password — takes effect immediately, no deploy needed:

```sh
# 1. Generate a fresh salt + digest for your new password. Substitute it,
#    and pick an iteration count within 1000–600000 (the range the Worker
#    accepts). The example uses 3000: the Workers Free plan allows only
#    10 ms of CPU per request, and a high count would blow that budget
#    (logins would fail with Error 1102), so 3000 is the free-plan
#    compromise. Once on a paid plan, raise it toward 600000 and
#    redeploy so the new version picks up the paid CPU default.
node -e "const c=require('crypto');const s=c.randomBytes(16);const it=3000;console.log('PW_SALT_B64URL=' + s.toString('base64url'));console.log('PW_ITERATIONS=' + it);console.log('PW_DIGEST_B64URL=' + c.pbkdf2Sync(Buffer.from('NEW-PASSWORD'),s,it,32,'sha512').toString('base64url'))"

# 2. Update each secret — paste the matching value at the prompt
npx wrangler secret put PW_SALT_B64URL
npx wrangler secret put PW_ITERATIONS
npx wrangler secret put PW_DIGEST_B64URL
```

Existing sessions stay valid until they expire; only new logins use the new password.

- **Backup** — `npm run db:export` writes a timestamped SQL dump of the production D1 (schema + data) to `backups/` (gitignored). Run it before any risky schema change. The dump contains session-token hashes and login/contact-attempt IPs, so keep it private and never commit it. It requires a Wrangler login with D1 read access (`wrangler whoami`).

## Edit the content

Projects and posts are stored in D1 (`projects` and `posts` tables) and rendered by the Worker on each request — there are no post files or hand-maintained lists to edit. Both are managed from the admin panel, which opens on a hub at `/admin` listing Traffic (`/admin/traffic`), Projects, and Writing: projects at `/admin/projects` (create/edit/delete, visibility and sort order; slugs are permanent once created) and posts at `/admin/posts` (create/edit/delete, draft/published toggle; a post's slug can be changed while it's a draft but locks once published). Post forms show a **live preview** box beside the editor that re-renders on every keystroke using the same shared Markdown renderer ([`src/assets/js/markdown.js`](src/assets/js/markdown.js)) as the server, and the Writing list has a full-page Preview link for a final check behind the login. The editor autosaves to `localStorage` as you type and restores unsaved changes on return (with a Discard option). Seed data in `src/worker.js` (`SEED_PROJECTS` / `SEED_POSTS`) is what a fresh database starts with (inserted once, guarded by a marker table) — after that, the admin panel is the source of truth.

The things edited by hand in this repo are:

- **Site copy and links** — in [`src/assets/index.html`](src/assets/index.html): hero, About, "Find me", contact form, and footer. The project grid and Writing list are replaced by the Worker from D1 via the `<!--PROJECTS-->` / `<!--POSTS-->` placeholders.
- **Styling** — [`src/assets/css/styles.css`](src/assets/css/styles.css); every theme colour is a CSS custom property in the two theme blocks at the top of the file (plus `prefers-contrast` overrides), so a palette change is a variable change per theme. `forced-colors` mode uses the OS system colours instead.
- **Behaviour** — [`src/assets/js/main.js`](src/assets/js/main.js) (theme toggle, reveal-on-scroll, contact form, tag filter) and the shared renderer in [`src/assets/js/markdown.js`](src/assets/js/markdown.js). Other static files: [`src/assets/404.html`](src/assets/404.html), [`src/assets/robots.txt`](src/assets/robots.txt), and `og-image.png`.

Post bodies are Markdown rendered by an allowlist-only renderer that escapes raw HTML. Supported: headings (a `#` renders as `h2`, since the post title is the `h1`), paragraphs, bold/italic, inline code and fenced code blocks, links and images (http/https, root-relative, or fragment URLs only), lists, blockquotes, tables, and `---` rules. Posts have optional comma-separated **tags**, shown as chips on the home list and post page, used as feed `<category>`s and JSON-LD `keywords` (when present), and power a client-side filter above the Writing list. Post pages emit `BlogPosting` JSON-LD. `/feed.xml` and `/sitemap.xml` are generated from published posts on each request, so publishing needs no extra file edits. `GET /posts/<slug>.html` 301s to the clean URL.

## Privacy / UK GDPR

- **Notice:** [`src/assets/privacy.html`](src/assets/privacy.html) (`/privacy`, linked from the footers and the sitemap) states the purposes, lawful bases (legitimate interests for analytics and admin auditing; consent on contact-form submission), processors (Cloudflare, plus Google for the Gmail inbox that receives contact messages), and retention periods. Update it whenever a data flow changes.
- **Retention is enforced by a daily cron** (`pruneOldData` in `src/worker.js`, `triggers.crons` in `wrangler.jsonc`): pageviews 12 months, login events 90 days, attempt windows, expired sessions. Blocked IPs are the exception — they stay blocked until unblocked manually.
- **ICO fee:** assessed as exempt — the site is purely personal/hobby, not used to solicit work. Re-check the ICO fee self-assessment if that changes.

## Email

- **Inbound (dashboard-managed, not in this repo):** Email Routing forwards `admin@skyjrat.com` — and, via a catch-all, anything else addressed to the domain — to the owner's personal inbox. Mail DNS records are managed by Cloudflare in the dashboard; nothing in this repo defines them.
- **Outbound (in this repo):** the contact form uses Cloudflare Email Sending via the `send_email` binding (`EMAIL` in `wrangler.jsonc`), sending *as* `admin@skyjrat.com` to the address in the `EMAIL_TO` secret. The submitter's name and address become the `reply-to`.
- **Contact form setup (one-time):** 1) verify your personal inbox as a destination address in the Cloudflare dashboard (Email Service → Email Sending); 2) set it as a secret: `npx wrangler secret put EMAIL_TO`. Until both are done, `POST /contact` returns 503 and the form shows an error. Messages are rate-limited to 3 per hour per IP (attempts are recorded before sending, so failed sends count too) and carry a honeypot field that silently drops bot submissions. Locally, `wrangler dev` simulates the `send_email` binding (it logs the message instead of sending), so set `EMAIL_TO` in `.dev.vars` to exercise the form end to end.

## Images (R2)

Post images are uploaded from the Writing editor (choose a file, add alt text, **Upload & insert** — it drops `![alt](/images/<key>)` into the body at the cursor). They are stored in an R2 bucket and served by the Worker at `/images/<key>` with immutable caching for a year. The upload parses the image header to record its intrinsic dimensions as R2 `customMetadata`, and rendered posts emit `width`/`height` (plus `loading="lazy"`/`decoding="async"`) so the layout reserves space and does not shift while images load; images without recorded dimensions still render, just without reserved space. JPEG, PNG, WebP and GIF, up to 5 MB; SVG is rejected (it can carry script). A post's first `/images/` image becomes its `og:image` (falling back to the site-wide `og-image.png`). Deleting a post does not delete its images.

**One-time setup (owner):** the bucket must exist before `wrangler deploy`:

```sh
npx wrangler r2 bucket create personal-site-images
npx wrangler r2 bucket list   # verify it appears
```

(or Cloudflare dashboard → Storage & Databases → R2 → Create bucket, same name.) No public bucket access or API tokens are needed — the Worker is the only reader, via the `IMAGES` binding in `wrangler.jsonc`. Local dev uses on-disk simulated R2, so `wrangler dev` needs no bucket.

## Checking before you push

`npm run check` syntax-checks the Worker, `main.js`, and the shared renderer (`node --check`) and then runs the full test suite in [`test/worker.test.js`](test/worker.test.js) — including tests that parse the inline scripts of generated pages and validate `wrangler.jsonc`. CI runs `npm run check` (and blocks the deploy on failure); the git pre-push hook runs the full `npm run check` automatically — enable it once per clone with `git config core.hooksPath .githooks`.

## How it works

- **Theme.** The theme is set before first paint from `localStorage`, falling back to the OS `prefers-color-scheme` setting, and is persisted when the header toggle is used. Public pages also follow OS theme changes until a manual choice is saved. The palettes are tuned for readability (AAA body text, AA secondary text, ≥3:1 component boundaries in both themes, no pure black/white), with `color-scheme` set so native form controls and scrollbars follow the theme, plus `prefers-contrast: more` and `forced-colors` support and `prefers-reduced-motion` handling.
- **Security headers.** Every request passes through the Worker (`run_worker_first`) so it can attach the same headers to public and admin responses: a per-request nonce CSP (`script-src 'self' 'nonce-…'` — no `unsafe-inline`), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, and a `Permissions-Policy` denying camera, geolocation, microphone, payment, and USB.
- **Rendering and caching.** `/`, `/posts/*`, `/feed.xml`, and `/sitemap.xml` are rendered by the Worker from D1. If D1 fails on `/` or `/posts/<slug>` and the same Worker isolate previously rendered that page successfully, the last good render is served stale; otherwise the response is 503. `/feed.xml` and `/sitemap.xml` have no stale cache and return 503 on failure. Other public requests are forwarded to the static-assets binding; the Worker only rewrites GET HTML responses to inject the shared theme and `/track` snippets and stamp the CSP nonce. Unknown paths are served as the styled `404.html` asset (404 status preserved) with the same injection.
- **Tracking.** The home, post, and 404 pages each fire one fire-and-forget, `keepalive` `POST /track` per load. Admin and login pages do not. `robots.txt` allows crawling of `/` but disallows `/admin`, `/hub`, and `/track`; admin and login pages also carry `noindex, nofollow` metadata.
- **Single source of truth for page chrome.** The theme pre-paint script and `/track` pixel are injected by the Worker into static HTML responses (and built into Worker-generated pages) — static pages carry no executable inline scripts, only external `<script src>` files (plus JSON-LD data in `index.html`). System fonts only, and no third-party scripts, fonts, or analytics requests.
