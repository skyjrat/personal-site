# Personal Site

**Live:** <https://skyjrat.com> (custom domain, worker is the origin; `www` 301-redirects to the apex) — deploys automatically on every push to `main`. The `workers.dev` URL, <https://personal-site.matthewrgamma.workers.dev>, serves the same deployment and is what CI smoke-tests against (GitHub runners get bot-challenged on the custom domain).

A personal website served by one Cloudflare Worker:

- `/` — the public site: a static HTML/CSS/JS shell (no frameworks, no build step, zero dependencies) whose Projects and Writing sections are rendered from D1
- `/admin` — a private admin hub behind a password: sessions, rate limiting, an analytics dashboard (`/admin/traffic`), and CRUD for projects and posts (`/hub` 301-redirects here — the old name)
- `/track` — the analytics pixel (one same-origin POST per public page load)
- `/posts/<slug>` — post pages rendered by the Worker from D1 (Markdown bodies, images in R2); `*.html` URLs 301 to the clean form
- unknown paths — a styled 404 page (tracked, so it doubles as a "people are looking for X" signal)

## Deploy

Pushing to `main` runs the GitHub Action (`.github/workflows/deploy.yml`), which installs dependencies, runs `npm test` (the full suite: Worker helpers, router integration, generated-script parsing, and config checks — a failure blocks the deploy), deploys via `npm run deploy`, and then smoke-tests the live site ([`scripts/smoke.sh`](scripts/smoke.sh)) — a failure there flags the deploy in the workflow run. Nothing else to do.

```sh
git add -A && git commit -m "changes" && git push
```

> **After every push: purge the cache.** The Cache Rule caches `/css/*`, `/js/*`, and `/og-image.png` at the edge for a month, so visitors would otherwise keep the previous CSS/JS until it expires. Once the deploy is green, go to **Caching → Purge Everything** in the Cloudflare dashboard. (The pre-push hook prints this reminder.)

> **One-time prerequisite — password secrets.** The worker reads the admin panel password's salt/iterations/digest from bindings (`PW_SALT_B64URL`, `PW_ITERATIONS`, `PW_DIGEST_B64URL`) — see [Admin panel](#admin-panel) for how to generate and set them. Until the three secrets exist, the public site works fine, but new admin logins fail with a 503 (existing sessions are unaffected). Set them **before** pushing the first build that reads these bindings.

## Run it locally

Requires Node 22+ — `nvm use` in this folder picks up the version from `.nvmrc`.

```sh
cp wrangler.dev.example.jsonc wrangler.dev.jsonc   # local-only config (gitignored)
cp .dev.vars.example .dev.vars                     # local-only secrets (gitignored)
npm ci            # install wrangler
npm run db:init   # one-time: create the tables in the local D1 simulation
npm run dev       # start the Worker on http://localhost:8787
```

Notes:

- Everything works locally, including the admin panel — but against a **local D1 simulation**. The gitignored `wrangler.dev.jsonc` uses a fake database id and `remote: false`, so local dev never touches the production database.
- The admin panel password for local dev lives in the gitignored `.dev.vars` file — a throwaway password, independent of the production one. The example template ships with a local-only password (`local-dev-only-change-me`); to use a different one, regenerate the three `PW_*` values (one-liner below, substituting your local password) and paste them in.
- The worker auto-creates the schema on first request (individual `IF NOT EXISTS` statements, never `db.batch()` — that path proved flaky in miniflare/workerd), so `db:init` is just a pre-warm; a fresh local database self-initialises on first request.
- Wipe local data anytime with `rm -rf .wrangler/state/v3/d1` and re-run `npm run db:init`.

## Admin panel

- Login: <https://skyjrat.com/admin/login> — issues a 30-day HttpOnly `Secure` `SameSite=Strict` session cookie; the raw token is never stored in D1 (only its SHA-256 hash), so a database dump alone can't be replayed as a cookie; brute-force rate limiting is per *trusted edge* IP in D1 (10 failed attempts per 15 minutes). Local dev sees the loopback address, so the limiter behaves identically there. Only `CF-Connecting-IP` is trusted — client-controlled headers like `x-forwarded-for` are deliberately ignored.
- The password is a PBKDF2-SHA-512 hash delivered as worker **secrets** — `PW_SALT_B64URL`, `PW_ITERATIONS`, `PW_DIGEST_B64URL`. It is never in code and never in git. (History note: the original salt/digest used to be constants in [`src/worker.js`](src/worker.js); this repository is public, so treat that first password as known and rotate it when you set the secrets.)
- **What the admin panel shows** — a hub linking to Traffic, Projects, and Writing. The traffic dashboard shows daily views over 7/28/365-day ranges (pure CSS bars, no chart library, plus a visually-hidden data table for screen readers), top pages, referrer buckets, and countries. Stored per page load: the path, the timestamp, a 2-letter country code from the Cloudflare edge, and a reduced referrer bucket (`github`, `search`, `hacker news`, `direct`, …). Never stored: visitor IPs, user agents, cookies, or raw referrer URLs. The `/track` endpoint only records real pages (`/` and `/posts/<slug>`) — anything else collapses to a single `/404` bucket — and sits behind an in-Worker per-IP flood valve (200 per 10 min per isolate) plus a global burst guard that samples ~1-in-10 once 2,000 views land in 10 minutes, so a loud bot can't burn the D1 write quota.

To change the password — takes effect immediately, no deploy needed:

```sh
# 1. generate a fresh salt + digest for your new password. Substitute it, and
#    choose iterations: 3000 on the Workers free plan (10 ms CPU budget),
#    60000+ on a paid plan. Use the same number in the PBKDF2 call.
node -e "const c=require('crypto');const s=c.randomBytes(16);const it=3000;console.log('PW_SALT_B64URL=' + s.toString('base64url'));console.log('PW_ITERATIONS=' + it);console.log('PW_DIGEST_B64URL=' + c.pbkdf2Sync(Buffer.from('NEW-PASSWORD'),s,it,32,'sha512').toString('base64url'))"

# 2. update each secret — paste the matching value at the prompt
npx wrangler secret put PW_SALT_B64URL
npx wrangler secret put PW_ITERATIONS
npx wrangler secret put PW_DIGEST_B64URL
```

Existing sessions stay valid until they expire; only new logins use the new password. (Sessions created before session tokens were hashed at rest are invalidated by that deploy — a one-time re-login.)

- **Backup** — `npm run db:export` writes a timestamped SQL dump of the production D1 (schema + data) to `backups/` (gitignored). Run it before any risky schema change. The dump contains session-token hashes and failed-login IPs, so keep it private and never commit it.

## Edit the content

Projects and posts are stored in D1 (`projects` and `posts` tables) and rendered by the Worker on each request — there are no post files or hand-maintained lists to edit. Both are managed from the admin panel, which opens on a hub at `/admin` listing Traffic (`/admin/traffic`), Projects, and Writing: projects at `/admin/projects` (create/edit/delete, visibility and sort order; slugs are permanent once created) and posts at `/admin/posts` (create/edit/delete, draft/published toggle; a post's slug can be changed while it's a draft but locks once published). Post forms show a **live preview** box beside the editor that re-renders on every keystroke using the same shared Markdown renderer (`src/assets/js/markdown.js`) as the server — the Writing list also has a full-page Preview link for a final check behind the login. Seed data in `src/worker.js` (`SEED_PROJECTS` / `SEED_POSTS`) is what a fresh database starts with; the only thing to edit by hand is:

- **Intro / links** — in [`src/assets/index.html`](src/assets/index.html): the hero, "Find me" section, and footer admin link. The project grid and Writing list are replaced by the Worker from D1 via the `<!--PROJECTS-->` / `<!--POSTS-->` placeholders.
- **Styling** — [`src/assets/css/styles.css`](src/assets/css/styles.css); all colors are CSS custom properties at the top of the file, so switching the accent or palette is a one-line change per theme.

Post bodies are Markdown (headings, paragraphs, emphasis, code, lists, blockquotes, tables, links, images — rendered by the Worker's allowlist-only renderer, which escapes raw HTML). Posts have optional comma-separated **tags**, shown as chips on the post page, used as feed `<category>`s and JSON-LD `keywords`, and power a client-side filter above the Writing list. Post pages emit `BlogPosting` JSON-LD. The editor autosaves to `localStorage` as you type and restores unsaved changes on return (with a Discard option). `/feed.xml` and `/sitemap.xml` are generated from published posts on each request, so publishing needs no extra file edits. `GET /posts/<slug>.html` 301s to the clean URL.

## Email

- `admin@skyjrat.com` — forwards to the owner's personal inbox via Cloudflare Email Routing; a **catch-all** forwards anything else addressed to the domain to the same inbox, so nothing is silently lost.
- The domain is also onboarded for **Cloudflare Email Sending** (the `cf-bounce.*` records), which the contact form uses to send notifications *as* `admin@skyjrat.com` via a `send_email` binding (`EMAIL` in `wrangler.jsonc`, no destination restriction — the recipient comes from a secret, so the personal inbox never lands in this public repo).
- **Contact form setup (one-time):** 1) verify your personal inbox as a *destination address* in the dashboard (Email Service → Email Sending — on the free plan only verified destinations can receive); 2) set it as a secret: `npx wrangler secret put EMAIL_TO`. Until both are done, `POST /contact` returns 503 and the form shows an error. Messages are rate-limited to 3/hour per IP and carry a honeypot field; the submitter's address becomes the `reply-to`. Locally, `wrangler dev` simulates the binding (it logs the message instead of sending), so set `EMAIL_TO` in `.dev.vars` to exercise the form end to end.
- Managed in the Cloudflare dashboard: **Compute → Email Service → Email Routing / Email Sending**. The destination address (personal inbox) is verified there; resending the verification link is on the same page.
- All mail DNS is created and **locked** by Cloudflare (apex MX ×3, apex SPF, routing DKIM at `cf2024-1._domainkey`, sending records at `cf-bounce.*`, DMARC `p=reject` at `_dmarc`) — so nothing in this repo touches email, and the dashboard's spoofing warning is permanently answered.

## Images (R2)

Post images are uploaded from the Writing editor (choose a file, add alt text, **Upload & insert** — it drops `![alt](/images/<key>)` into the body at the cursor). They are stored in an R2 bucket and served by the Worker at `/images/<key>` with immutable caching. JPEG, PNG, WebP and GIF, up to 5 MB; SVG is rejected (it can carry script). A post's first `/images/` image becomes its `og:image`. Deleting a post does not delete its images.

**One-time setup (owner):** the bucket must exist before `wrangler deploy`. From the project folder:

```sh
npx wrangler r2 bucket create personal-site-images
npx wrangler r2 bucket list   # verify it appears
```

(or Cloudflare dashboard → Storage & Databases → R2 → Create bucket, same name.) No public bucket access or API tokens are needed — the Worker is the only reader, via the `IMAGES` binding in `wrangler.jsonc`. Local dev uses on-disk simulated R2, so `wrangler dev` needs no bucket. R2's free tier covers a personal site comfortably.

## Checking before you push

`npm run check` syntax-checks the Worker and shared renderer and runs the full test suite — including tests that parse every generated page's inline scripts (a template-literal escaping bug can kill a page's JS while the HTML looks fine) and validate `wrangler.jsonc`. CI runs the same tests and blocks the deploy on failure. A git pre-push hook runs `npm run check` automatically; enable it once per clone with `git config core.hooksPath .githooks`.

## Notes

- Dark mode follows the OS setting; the header toggle overrides it and persists in `localStorage`.
- All requests pass through the Worker (`run_worker_first`) so it can attach security headers (CSP, `nosniff`, frame/permissions policy) to public responses as well as the admin panel. `/`, `/posts/*`, `/feed.xml`, and `/sitemap.xml` are rendered by the Worker from D1 (last good render is served stale if D1 fails; without a database they return 503). Other public requests are forwarded to the static-assets platform, which serves them with `max-age=0, must-revalidate`.
- Unknown paths serve a styled `404.html` (assets `not_found_handling: "404-page"`).
- Each public page (including 404s) fires one same-origin `POST /track` per load — fire-and-forget with `keepalive`. `robots.txt` keeps search engines away from `/admin` and `/track`.
- The theme pre-paint script and `/track` pixel are injected by the Worker into every static HTML response (single source of truth in `src/worker.js`) — static pages only carry their external `<script src>` files.
- Only system fonts and zero third-party network requests — including for analytics.
