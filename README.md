# Personal Site

A single-page personal website in plain HTML, CSS, and JavaScript — no frameworks, no build step, no dependencies.

## Run it locally

From this folder:

```sh
python3 -m http.server 8080
```

Then open <http://localhost:8080>. Any static file server works (`npx serve`, `php -S localhost:8080`, etc.).

## Edit the content

Everything lives in [`index.html`](index.html). Look for `<!-- EDIT ME -->` comments to replace:

- Your name (nav, hero, footer)
- The hero pitch line
- About paragraphs
- Projects (title, blurb, tags, link)
- Writing entries (date, title, excerpt, link)
- Contact links (email, GitHub, Mastodon)

Styling lives in [`css/styles.css`](css/styles.css) — all colors are CSS custom properties at the top of the file, so switching the accent color or palette is a one-line change per theme.

## Make it public

Once the site looks right, deployment is one of these free options (no code changes needed — point the host at this folder):

- **Cloudflare Pages** — `wrangler pages deploy .`
- **Netlify** — drag this folder onto app.netlify.com, or `netlify deploy`
- **GitHub Pages** — push this folder as a repo, enable Pages for it

## Notes

- Dark mode follows the OS setting automatically; the header toggle overrides it and persists in `localStorage`.
- Only uses system fonts and zero network requests.
