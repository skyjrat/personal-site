# Personal Site

**Live:** <https://personal-site.matthewrgamma.workers.dev> — deploys automatically on every push to `main`.

A personal website served by one Cloudflare Worker:

- `/` — the public site (plain HTML/CSS/JS static assets, no frameworks, no build step, zero dependencies)
- `/hub` — a small private hub behind a password (sessions + rate limiting stored in a D1 database)

## Deploy

Pushing to `main` runs the GitHub Action (`.github/workflows/deploy.yml`), which installs dependencies and runs `npx wrangler deploy`. Nothing else to do.

```sh
git add -A && git commit -m "changes" && git push
```

## Run it locally

Requires Node 22+ — `nvm use` in this folder picks up the version from `.nvmrc`.

```sh
npm ci            # install wrangler
npm run db:init   # one-time: create the tables in the local D1 simulation
npm run dev       # start the Worker on http://localhost:8787
```

Notes:

- Everything works locally, including the hub — but against a **local D1 simulation**. The gitignored `wrangler.dev.jsonc` uses a fake database id and `remote: false`, so local dev never touches the production database.
- The current miniflare release has a bug in the local D1 `batch()` path (workerd/miniflare version skew), so `db:init` pre-creates the tables; the worker's own auto-migration batch is unreachable in local dev. In production the schema is created automatically on first use.
- Wipe local data anytime with `rm -rf .wrangler/state/v3/d1` and re-run `npm run db:init`.

## Hub administration

- Login: <https://personal-site.matthewrgamma.workers.dev/hub/login> — issues a 30-day HttpOnly `Secure` `SameSite=Strict` session cookie; brute-force rate limiting is per-IP in D1.
- The password is stored as a PBKDF2-SHA-512 hash in [`src/worker.js`](src/worker.js) (the `PW_*` constants). To change the password: generate a new digest (e.g. `node -e "console.log(require('crypto').pbkdf2Sync(Buffer.from('NEW-PASSWORD'), salt, 3000, 32, 'sha512').toString('base64url'))"`), replace `PW_DIGEST_B64URL`, push. Phase 2 moves this into the database with a change-UI.

## Edit the content

- **Projects / intro / links** — in [`src/assets/index.html`](src/assets/index.html); above the project cards there's an `EDIT ME` comment, and the GitHub link appears in the hero and the "Find me" section.
- **Posts** — append entries to [`src/assets/js/posts.js`](src/assets/js/posts.js); the Writing section renders itself from that list (the format is commented inside the file).
- **Styling** — [`src/assets/css/styles.css`](src/assets/css/styles.css); all colors are CSS custom properties at the top of the file, so switching the accent or palette is a one-line change per theme.

## Notes

- Dark mode follows the OS setting; the header toggle overrides it and persists in `localStorage`.
- The Worker only runs code for `/hub` requests; public assets are served directly by the platform, so the public site has no database dependency.
- Only system fonts and zero third-party network requests.
