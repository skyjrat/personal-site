# Personal Site

**Live:** <https://personal-site.matthewrgamma.workers.dev> (Cloudflare Pages — redeploys automatically on every push to `main`)

A single-page personal website in plain HTML, CSS, and JavaScript — no frameworks, no build step, no dependencies.

## Run it locally

From this folder:

```sh
python3 -m http.server 8080
```

Then open <http://localhost:8080>. Any static file server works (`npx serve`, `php -S localhost:8080`, etc.).

## Edit the content

- **Projects** — in [`index.html`](index.html), above the project cards there's an `EDIT ME` comment.
- **Posts** — append entries to [`js/posts.js`](js/posts.js); the Writing section renders itself from that list (see the format comment inside the file).
- **Links** — the GitHub link appears in the hero and the "Find me" section of [`index.html`](index.html).

Styling lives in [`css/styles.css`](css/styles.css) — all colors are CSS custom properties at the top of the file, so switching the accent color or palette is a one-line change per theme.

## Hosting

The site is published on **Cloudflare Pages** at <https://personal-site.matthewrgamma.workers.dev>.

The Pages project is connected to the `skyjrat/personal-site` GitHub repo:

- Push to `main` → production deploys automatically (~15s)
- Push a branch / open a PR → disposable preview URL

To update the live site:

```sh
git add -A && git commit -m "changes" && git push
```

## Notes

- Dark mode follows the OS setting automatically; the header toggle overrides it and persists in `localStorage`.
- Only uses system fonts and zero network requests.
