/* =====================================================================
   skyjrat — personal site (dynamic)

   One Worker serves everything:
     www          → 301 to the apex (www.skyjrat.com is a redirector only)
     /            → public site (static assets: current design)
     /css, /js…   → static assets
     (unknown)    → styled 404 page (asset, via not_found_handling)
     /admin        → private admin panel (session required) — analytics dashboard
     /admin/login  → password login (public form, rate-limited)
     /admin/logout → ends the session
     /hub          → legacy name — 301-redirects to the matching /admin path
     /track        → privacy-friendly view tracking (public pixel, flood-valved)

   `run_worker_first` routes *all* requests through this Worker first so it
   can attach security headers to public responses too (see
   withSecurityHeaders). Public requests are then forwarded to the static
   assets binding and never touch D1 — the public site has no database
   dependency, even if the database binding is missing or broken.

   Private area protection (defense layers):
     1. PBKDF2-SHA-512 password, checked in the Worker — salt/iterations/
        digest arrive as bindings (PW_*), never shipped to the browser
     2. brute-force rate limiting per trusted edge IP (D1)
     3. SHA-256-hashed session tokens in D1 (raw tokens never stored),
        HttpOnly+Secure+SameSite=Strict cookie
        with a 30-day expiry
   Everything under /admin is unreachable without a valid session; the
   private content (currently just this page) is produced by code, not
   exposed as files.

   ===================================================================== */

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

// The password is NOT in this file. The PBKDF2-SHA-512 salt, iteration
// count and digest arrive as bindings (pure WebCrypto — no WASM, no
// dependencies in the bundle):
//   PW_SALT_B64URL   — base64url-encoded salt (16 bytes)
//   PW_ITERATIONS    — decimal string, e.g. "3000"
//   PW_DIGEST_B64URL — base64url-encoded 32-byte digest
//
// Production: Cloudflare secrets (`npx wrangler secret put <name>`).
// Local dev:  the gitignored .dev.vars file, same names, throwaway password.
// See README → "Admin panel" for how to change the password.
//
// History note: the initial salt/digest used to live here as constants;
// this repository is public, so treat the original password as known and
// rotate it via the secrets.

const MAX_PASSWORD_LEN = 256; // bounds PBKDF2 CPU cost on the login endpoint
const SESSION_TTL_SEC = 30 * 24 * 3600; // 30 days
const MAX_ATTEMPTS = 10; // failed logins allowed per IP…
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000; // …per 15-minute window
const CONTACT_MAX_ATTEMPTS = 3; // submissions allowed per IP…
const CONTACT_WINDOW_MS = 60 * 60 * 1000; // …per hour
const CONTACT_FROM = "admin@skyjrat.com"; // verified sender (Email Sending)

// ---------------------------------------------------------------------------
// Schema — applied automatically on first request
// ---------------------------------------------------------------------------

// sessions.token stores the SHA-256 hash of the cookie's raw token —
// the raw token is only ever held by the browser, never in D1.
const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS login_attempts (ip TEXT NOT NULL, ts INTEGER NOT NULL)",
  // Analytics. Deliberately low-PII: no visitor IPs, no user agents, no
  // cookies — only the path, the timestamp, a coarse country code from the
  // edge, and a reduced referrer bucket. (raw IP: none; raw referrer: none)
  "CREATE TABLE IF NOT EXISTS pageviews (path TEXT NOT NULL, ts INTEGER NOT NULL, country TEXT NOT NULL DEFAULT '-', referrer TEXT NOT NULL DEFAULT 'direct')",
  "CREATE INDEX IF NOT EXISTS idx_pageviews_ts ON pageviews (ts)",
  "CREATE TABLE IF NOT EXISTS contact_attempts (ip TEXT NOT NULL, ts INTEGER NOT NULL)",
];

let schemaReady = false; // per-isolate flag

async function ensureSchema(db) {
  if (schemaReady) return;
  // Run each statement individually, never via db.batch(): workerd's D1
  // batch() path has been flaky across releases (the same bug the README
  // documents for local miniflare), and one failing batch would 500 every
  // /admin request — including login. Every statement is IF NOT EXISTS, so a
  // healthy database pays a handful of cheap no-ops on the first request of
  // each cold isolate.
  let ok = true;
  for (const stmt of SCHEMA) {
    try {
      await db.prepare(stmt).run();
    } catch (err) {
      // Leave schemaReady false so the next request retries — a transient
      // D1 failure must not disable migrations for the isolate's lifetime.
      ok = false;
      console.error("schema migration statement failed:", err);
    }
  }
  schemaReady = ok;
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function randomToken() {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

// Session tokens are stored only as SHA-256 hashes, so a database dump
// alone cannot be replayed as a cookie. The raw token stays client-side.
async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );
  return base64url(new Uint8Array(digest));
}

function html(body) {
  return new Response(body, {
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// The only IP value we trust for rate limiting is CF-Connecting-IP, which
// the Cloudflare edge sets for every request (and local dev sets to the
// loopback address — so the limiter behaves the same in wrangler dev).
// Client-controlled headers (e.g. x-forwarded-for) must NOT be used as a
// fallback: an attacker could otherwise mint a fresh bucket per request.
// In an environment that provides no trusted IP, we return an unguessable
// per-request id so requests can neither share nor spoof a bucket.
function clientIp(req) {
  const ip = req.headers.get("CF-Connecting-IP");
  if (ip) return ip;
  return "untrusted:" + randomToken();
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[c]);
}

function readSessionCookie(req) {
  const m = (req.headers.get("cookie") || "").match(/(?:^|;\s*)sid=([A-Za-z0-9_-]+)/);
  return m ? m[1] : null;
}

function base64urlToBytes(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Valid auth binding set, or null when the Worker is misconfigured.
// A malformed binding (bad base64, wrong digest length, absurd iteration
// count) must fail closed with a 503, never throw into a 500 — and never
// allow an unbounded PBKDF2 cost before the rate limiter runs.
const MIN_ITERATIONS = 1000; // below this, a hash is trivially weak
const MAX_ITERATIONS = 600000; // OWASP-recommended for PBKDF2-SHA-512
const DIGEST_BYTES = 32; // verifyPassword derives exactly 256 bits

function getAuthConfig(env) {
  const saltStr = env.PW_SALT_B64URL;
  const digestStr = env.PW_DIGEST_B64URL;
  const iterations = Number(env.PW_ITERATIONS);
  if (!saltStr || !digestStr) return null;
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    return null;
  }
  let salt, digest;
  try {
    salt = base64urlToBytes(saltStr);
    digest = base64urlToBytes(digestStr);
  } catch {
    return null; // invalid base64url — misconfigured, not a server crash
  }
  if (salt.length < 16 || salt.length > 64 || digest.length !== DIGEST_BYTES) return null;
  return { salt, iterations, digest };
}

// PBKDF2-SHA-512 via WebCrypto. A few ms of CPU at the configured iteration
// count — comfortably inside the per-request CPU budget.
async function verifyPassword(password, auth) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: auth.salt, iterations: auth.iterations, hash: "SHA-512" },
    key,
    256
  );
  const digest = new Uint8Array(bits);
  const expected = auth.digest;
  // Constant-time comparison over the shared prefix; a length mismatch
  // already fails, and reading past either array would only add noise.
  let diff = digest.length === expected.length ? 0 : 1;
  for (let i = 0; i < Math.min(digest.length, expected.length); i++) {
    diff |= digest[i] ^ expected[i];
  }
  return diff === 0;
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

async function getSessionToken(req, db) {
  const token = readSessionCookie(req);
  if (!token) return null;
  const row = await db
    .prepare("SELECT token FROM sessions WHERE token = ? AND expires_at > ?")
    .bind(await hashToken(token), Date.now())
    .first();
  return row ? row.token : null; // stored hash — callers only test truthiness
}

async function issueSession(db) {
  const token = randomToken();
  const now = Date.now();
  await db
    .prepare("INSERT INTO sessions (token, created_at, expires_at) VALUES (?, ?, ?)")
    .bind(await hashToken(token), now, now + SESSION_TTL_SEC * 1000)
    .run();
  await db.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now).run(); // prune
  return token;
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

async function isRateLimited(db, ip) {
  const cutoff = Date.now() - ATTEMPT_WINDOW_MS;
  await db.prepare("DELETE FROM login_attempts WHERE ts < ?").bind(cutoff).run();
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM login_attempts WHERE ip = ?")
    .bind(ip)
    .first();
  return row ? row.n >= MAX_ATTEMPTS : false;
}

// ---------------------------------------------------------------------------
// Security headers — attached to every response (public and admin panel)
// ---------------------------------------------------------------------------

// The site makes zero third-party requests, so a narrow 'self' policy is
// sufficient. Inline scripts (theme pre-paint in <head>, the login form)
// and static-asset pages are authorised with a fresh per-request nonce
// instead of 'unsafe-inline' — an injected script would need to know the
// nonce, which only exists in this response. No page uses inline style
// attributes or <style> blocks, so style-src stays 'self'.
function buildCSP(nonce) {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self'",
    "img-src 'self' data:", // the favicon is a data: URI
    "font-src 'self'",
    "connect-src 'self'", // the login fetch is same-origin
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");
}

// 128-bit random nonce, base64url-encoded (same alphabet as session tokens).
function nonceForRequest() {
  return base64url(crypto.getRandomValues(new Uint8Array(16)));
}

// Stamp `nonce="..."` onto every inline <script> / <style> tag in a static
// HTML document, leaving external (src=) scripts untouched. Static assets
// are plain files, so the Worker rewrites them on the way out — the nonce
// is fresh per response, so a cached copy can never carry a valid one.
function injectNonce(htmlText, nonce) {
  const stamp = (tag) =>
    /\b(src|nonce)=/i.test(tag) ? tag : tag.replace(/>$/, ` nonce="${nonce}">`);
  return htmlText
    .replace(/<script\b[^>]*>/gi, stamp)
    .replace(/<style\b[^>]*>/gi, stamp);
}

// The theme pre-paint script and the /track pixel are owned here, not
// duplicated across every static HTML file: the router injects both into
// static responses (see injectStaticSnippets), and PAGE_SHELL uses
// THEME_SCRIPT for worker-generated pages. Both carry the request nonce.
const THEME_SCRIPT = (nonce) => `<script id="theme-init" nonce="${nonce}">
    // Set theme before first paint to avoid a flash of the wrong theme.
    (function () {
      var d = document.documentElement;
      d.classList.add("js");
      var saved = null;
      try { saved = localStorage.getItem("theme"); } catch (e) {}
      var theme = saved === "light" || saved === "dark"
        ? saved
        : (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
      d.setAttribute("data-theme", theme);
    })();
  </script>`;

const TRACK_SCRIPT = (nonce) => `<script id="track-pixel" nonce="${nonce}">
    // Privacy-friendly analytics: one same-origin POST per page load.
    // No cookies, no fingerprinting, no third parties. The server side is
    // /track in src/worker.js; it stores only the path, day, country code,
    // and a coarse referrer bucket.
    (function () {
      try {
        fetch("/track", {
          method: "POST",
          body: JSON.stringify({ p: location.pathname, r: document.referrer || "" }),
          keepalive: true,
        });
      } catch (e) {}
    })();
  </script>`;

// Inject the shared snippets into a static HTML document: the theme
// script just before </head> (still synchronous, so pre-paint), the
// pixel just before </body>. Idempotent — already-stamped markers are
// left alone, and documents without a head/body anchor are unchanged.
function injectStaticSnippets(htmlText, nonce) {
  let out = htmlText;
  if (!out.includes('id="theme-init"') && out.includes("</head>")) {
    out = out.replace("</head>", THEME_SCRIPT(nonce) + "\n</head>");
  }
  if (!out.includes('id="track-pixel"') && out.includes("</body>")) {
    out = out.replace("</body>", TRACK_SCRIPT(nonce) + "\n</body>");
  }
  return out;
}

function withSecurityHeaders(res, nonce) {
  const headers = new Headers(res.headers);
  headers.set("content-security-policy", buildCSP(nonce));
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "strict-origin-when-cross-origin");
  headers.set(
    "permissions-policy",
    "camera=(), geolocation=(), microphone=(), payment=(), usb=()"
  );
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

// ---------------------------------------------------------------------------
// Contact form — POST /contact
// ---------------------------------------------------------------------------

// Validate a contact submission. Returns trimmed values or a generic
// error. CR/LF are rejected in name/email (header-injection guard) and
// lengths are bounded before the values reach an email subject/body.
function validateContact(body) {
  const bad = (error) => ({ ok: false, error });
  if (!body || typeof body !== "object") return bad("invalid request");
  const { name, email, message } = body;
  if (typeof name !== "string" || typeof email !== "string" || typeof message !== "string") {
    return bad("name, email and message are required");
  }
  const cleanName = name.trim();
  const cleanEmail = email.trim();
  const cleanMessage = message.trim();
  if (!cleanName || cleanName.length > 80 || /[\r\n]/.test(cleanName)) return bad("please enter your name");
  if (!cleanEmail || cleanEmail.length > 254 || /[\r\n]/.test(cleanEmail) || !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(cleanEmail)) {
    return bad("please enter a valid email address");
  }
  if (!cleanMessage || cleanMessage.length > 4000) return bad("please enter a message (up to 4000 characters)");
  return { ok: true, name: cleanName, email: cleanEmail, message: cleanMessage };
}

async function isContactRateLimited(db, ip) {
  const cutoff = Date.now() - CONTACT_WINDOW_MS;
  await db.prepare("DELETE FROM contact_attempts WHERE ts < ?").bind(cutoff).run();
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM contact_attempts WHERE ip = ?")
    .bind(ip)
    .first();
  return row ? row.n >= CONTACT_MAX_ATTEMPTS : false;
}

async function handleContact(req, env) {
  if (req.method !== "POST") {
    return new Response("Method not allowed", { status: 405, headers: { allow: "POST" } });
  }
  if (!env.EMAIL) {
    console.error("contact: EMAIL binding is missing");
    return json({ error: "contact form is unavailable" }, 503);
  }
  let body;
  try {
    body = await req.json();
  } catch {
    return json({ error: "invalid request" }, 400);
  }
  // Honeypot: a filled hidden field means a bot. Pretend success so it
  // learns nothing, and send nothing.
  if (typeof body?.website === "string" && body.website.trim() !== "") {
    return json({ ok: true });
  }
  const valid = validateContact(body);
  if (!valid.ok) return json({ error: valid.error }, 400);
  if (!env.DB) return json({ error: "contact form is unavailable" }, 503);
  if (!env.EMAIL_TO) {
    console.error("contact: EMAIL_TO secret is not set");
    return json({ error: "contact form is unavailable" }, 503);
  }

  await ensureSchema(env.DB);
  const ip = clientIp(req);
  if (await isContactRateLimited(env.DB, ip)) {
    return json({ error: "too many messages — please try again in an hour" }, 429);
  }
  // Record before sending so failed sends count against the limit too.
  await env.DB
    .prepare("INSERT INTO contact_attempts (ip, ts) VALUES (?, ?)")
    .bind(ip, Date.now())
    .run();

  try {
    await env.EMAIL.send({
      to: env.EMAIL_TO,
      from: { email: CONTACT_FROM, name: "skyjrat contact form" },
      replyTo: { email: valid.email, name: valid.name },
      subject: `Contact form: ${valid.name}`,
      text: `Name: ${valid.name}\nEmail: ${valid.email}\n\n${valid.message}\n\n— sent from the skyjrat.com contact form`,
    });
  } catch (err) {
    console.error("contact: email send failed:", err);
    return json({ error: "your message could not be sent — please try again later" }, 502);
  }
  return json({ ok: true });
}

// ---------------------------------------------------------------------------
// Analytics — /track and the admin panel dashboard
// ---------------------------------------------------------------------------

// Flood valve for /track — in-memory, per-isolate (isolates are ephemeral,
// so this is a crude but cheap bound on a chatty client or a loud bot;
// it is a quota protector, not a security boundary). Passing it still costs
// one D1 write per view.
const TRACK_LIMIT = 200; // per IP…
const TRACK_WINDOW_MS = 10 * 60 * 1000; // …per 10-minute window
const TRACK_MAP_CAP = 4000; // entries before a full (crude) eviction

// Burst sampling: normal traffic is recorded 100% (exact counts matter
// for a personal dashboard). Only once a global burst threshold is hit —
// far above anything this site should ever see — do we sample, so a
// distributed flood can't burn the D1 write quota either. The per-IP
// valve above is the cheap first line; this is the global second line.
const TRACK_BURST_THRESHOLD = 2000; // pageviews recorded in the window…
const TRACK_BURST_WINDOW_MS = 10 * 60 * 1000; // …last 10 minutes
const TRACK_SAMPLE_RATE = 0.1; // above the threshold, record ~1 in 10

function inBurst(recentCount) {
  return recentCount > TRACK_BURST_THRESHOLD;
}

const trackBuckets = new Map(); // ip -> { n, resetAt }

function trackAllowed(ip) {
  const now = Date.now();
  if (trackBuckets.size > TRACK_MAP_CAP) trackBuckets.clear();
  let b = trackBuckets.get(ip);
  if (!b || b.resetAt < now) {
    b = { n: 0, resetAt: now + TRACK_WINDOW_MS };
    trackBuckets.set(ip, b);
  }
  b.n += 1;
  return b.n <= TRACK_LIMIT;
}

// Reduce a raw referrer URL to a small stable bucket — the only referrer
// data we persist. Raw referrers can contain PII in query strings, so the
// full URL is discarded after bucketing.
function bucketReferrer(raw, ownHost) {
  if (!raw) return "direct";
  let host;
  try {
    host = new URL(raw).hostname.replace(/^www\./, "");
  } catch {
    return "other";
  }
  if (!host || host === ownHost) return "this site";
  const ends = (suffix) => host === suffix || host.endsWith("." + suffix);
  if (ends("github.com") || ends("github.io")) return "github";
  if (ends("x.com") || ends("twitter.com")) return "x / twitter";
  if (host === "news.ycombinator.com") return "hacker news";
  if (ends("reddit.com")) return "reddit";
  if (ends("mastodon.social") || host.includes("mastodon")) return "mastodon";
  if (ends("linkedin.com")) return "linkedin";
  if (
    ends("google.com") ||
    ends("google.co.uk") ||
    ends("bing.com") ||
    ends("duckduckgo.com") ||
    ends("baidu.com") ||
    ends("yandex.com")
  )
    return "search";
  return "other";
}

// Only real page loads are recorded, by pattern. The site is exactly two
// kinds of page: the home page and /posts/<slug> — so anything else the
// client claims (a fabricated top page, /admin, /css/…) collapses to a
// single "/404" bucket. That keeps a "people are looking for X" volume
// signal without letting anyone invent dashboard entries. New top-level
// pages: add a branch here.
function normalizeTrackPath(raw) {
  if (typeof raw !== "string" || raw.length > 200 || !raw.startsWith("/")) return "/";
  if (raw === "/") return "/";
  const m = raw.match(/^\/posts\/([A-Za-z0-9][A-Za-z0-9_-]*)(?:\.html)?$/);
  if (m) return "/posts/" + m[1];
  return "/404";
}

async function handleTrack(req, env) {
  if (req.method !== "POST") {
    return new Response("Method not allowed", {
      status: 405,
      headers: { allow: "POST" },
    });
  }

  // The pixel must never fail or leak: 204 in every case, errors only in logs.
  try {
    if (!env.DB) return new Response(null, { status: 204 });

    const ip = clientIp(req);
    if (!trackAllowed(ip)) return new Response(null, { status: 204 }); // swallow floods quietly

    // Public pages can track before anyone has ever visited /admin, so make
    // sure the table exists here too (per-isolate probe; statements are
    // IF NOT EXISTS, so re-running them is a no-op).
    await ensureSchema(env.DB);

    let path = "/";
    let referrer = "";
    try {
      const body = await req.json();
      if (typeof body?.p === "string") path = normalizeTrackPath(body.p);
      if (typeof body?.r === "string") referrer = body.r;
    } catch {
      // malformed body — record what we can
    }
    if (referrer.length > 300) referrer = referrer.slice(0, 300);

    // Global burst guard: one D1 read per hit (reads are far cheaper than
    // writes). Above the threshold we sample instead of recording every
    // hit, so a distributed flood degrades the dashboard rather than the
    // write quota.
    const recent =
      (await env.DB
        .prepare("SELECT COUNT(*) AS n FROM pageviews WHERE ts >= ?")
        .bind(Date.now() - TRACK_BURST_WINDOW_MS)
        .first())?.n ?? 0;
    if (inBurst(recent) && Math.random() >= TRACK_SAMPLE_RATE) {
      return new Response(null, { status: 204 });
    }

    await env.DB
      .prepare("INSERT INTO pageviews (path, ts, country, referrer) VALUES (?, ?, ?, ?)")
      .bind(path, Date.now(), req.headers.get("CF-IPCountry") || "-", bucketReferrer(referrer, new URL(req.url).hostname))
      .run();
  } catch (err) {
    console.error("track failed:", err);
  }
  return new Response(null, { status: 204 });
}

// Dashboard queries. All read-only; volumes on a personal site are tiny.
// The seven reads are independent, so run them concurrently instead of
// paying seven sequential D1 round-trips per dashboard load.
async function fetchStats(db, rangeParam) {
  const rangeDays = [7, 28, 365].includes(Number(rangeParam)) ? Number(rangeParam) : 28;
  const since = Date.now() - rangeDays * 86400000;

  const [dailyRes, totalRow, distinctRow, topRes, refRes, countryRes, allTimeRow] =
    await Promise.all([
      db.prepare("SELECT date(ts / 1000, 'unixepoch') AS d, COUNT(*) AS n FROM pageviews WHERE ts >= ? GROUP BY d ORDER BY d").bind(since).all(),
      db.prepare("SELECT COUNT(*) AS n FROM pageviews WHERE ts >= ?").bind(since).first(),
      db.prepare("SELECT COUNT(*) AS n FROM (SELECT DISTINCT path FROM pageviews WHERE ts >= ?)").bind(since).first(),
      db.prepare("SELECT path, COUNT(*) AS n FROM pageviews WHERE ts >= ? GROUP BY path ORDER BY n DESC, path ASC LIMIT 8").bind(since).all(),
      db.prepare("SELECT referrer, COUNT(*) AS n FROM pageviews WHERE ts >= ? GROUP BY referrer ORDER BY n DESC LIMIT 6").bind(since).all(),
      db.prepare("SELECT country, COUNT(*) AS n FROM pageviews WHERE ts >= ? AND country != '-' GROUP BY country ORDER BY n DESC LIMIT 6").bind(since).all(),
      db.prepare("SELECT COUNT(*) AS n, MIN(ts) AS first FROM pageviews").first(),
    ]);

  return {
    rangeDays,
    daily: dailyRes.results,
    total: totalRow?.n ?? 0,
    distinct: distinctRow?.n ?? 0,
    topPaths: topRes.results,
    referrers: refRes.results,
    countries: countryRes.results,
    allTime: allTimeRow ?? { n: 0, first: null },
  };
}

// Fill in zero-view days so the chart spans the whole range (UTC days).
function buildSeries(daily, rangeDays) {
  const byDay = new Map(daily.map((r) => [r.d, Number(r.n)]));
  const days = [];
  const now = Date.now();
  for (let i = rangeDays - 1; i >= 0; i--) {
    const key = new Date(now - i * 86400000).toISOString().slice(0, 10);
    days.push({ d: key, n: byDay.get(key) || 0 });
  }
  return days;
}

function fmtDay(ts) {
  return new Date(ts).toISOString().slice(0, 10);
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

const PAGE_SHELL = (title, body, nonce) => `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <meta name="robots" content="noindex, nofollow" />
  <link rel="stylesheet" href="/css/styles.css" />
  ${THEME_SCRIPT(nonce)}
</head>
<body>
${body}
</body>
</html>`;

function loginPage(error, nonce) {
  return html(
    PAGE_SHELL(
      "skyjrat — sign in",
      `<main class="private-main">
  <div class="auth-card">
    <h1>skyjrat<span class="accent-dot">.</span></h1>
    <p class="muted">This area is private. Enter your password.</p>
    <form id="login-form">
      <input type="password" id="pw" name="password" required autofocus autocomplete="current-password" aria-label="Password" placeholder="password" />
      <button class="btn btn-primary" type="submit">Unlock</button>
    </form>
    <p class="auth-error" id="err" role="alert">${error ? escapeHtml(error) : ""}</p>
    <p class="auth-back"><a href="/">← back to the site</a></p>
  </div>
</main>
<script nonce="${nonce}">
  var form = document.getElementById("login-form");
  var err = document.getElementById("err");
  var btn = form.querySelector("button[type=submit]");
  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (btn.disabled) return; // in flight — don't double-submit (or double-count a failed attempt)
    btn.disabled = true;
    err.textContent = "";
    fetch("/admin/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ password: document.getElementById("pw").value }),
    })
      .then(function (r) {
        if (r.ok) { location.href = "/admin"; }
        else
          return r
            .json()
            .catch(function () { return { error: "something went wrong" }; })
            .then(function (d) { err.textContent = d.error; btn.disabled = false; });
      })
      .catch(function () { err.textContent = "network error"; btn.disabled = false; });
  });
</script>`,
      nonce
    )
  );
}

function adminPage(s, nonce) {
  const series = buildSeries(s.daily, s.rangeDays);
  const maxDay = Math.max(1, ...series.map((d) => d.n));
  const rangeLabel = s.rangeDays === 365 ? "1 year" : s.rangeDays + " days";
  const plural = (n) => (n === 1 ? "" : "s");

  // The bars are decorative (aria-hidden): exact values live in a
  // visually-hidden data table, so screen-reader and keyboard users get
  // the numbers instead of 365 hover-only tooltips — and it still reads
  // correctly with JS off, since the table is server-rendered.
  const chartTable =
    s.total > 0
      ? `<table class="visually-hidden"><caption>Daily views by day (UTC)</caption><thead><tr><th scope="col">Day</th><th scope="col">Views</th></tr></thead><tbody>` +
        series
          .map((d) => `<tr><th scope="row">${d.d}</th><td>${d.n}</td></tr>`)
          .join("") +
        `</tbody></table>`
      : "";

  const chart =
    s.total > 0
      ? `<div class="chart${s.rangeDays > 90 ? " narrow" : ""}" aria-hidden="true">` +
        series
          .map(
            (d) =>
              `<div class="bar" data-height="${Math.max(2, Math.round((d.n / maxDay) * 100))}" title="${d.d} — ${d.n} view${plural(d.n)}"></div>`
          )
          .join("") +
        `</div>
      <p class="chart-legend">daily views · ${escapeHtml(rangeLabel)} · days are UTC — hover a bar for details</p>${chartTable}`
      : `<p class="muted">No views yet. The moment a page load is recorded it will show up here.</p>`;

  const maxPath = Math.max(1, ...s.topPaths.map((r) => Number(r.n)));
  const topRows = s.topPaths.length
    ? s.topPaths
        .map((r) => {
          const n = Number(r.n);
          return `<div class="top-row">
      <span class="count">${n} view${plural(n)}</span>
      <div class="top-main">
        <span class="path" title="${escapeHtml(r.path)}">${escapeHtml(r.path)}</span>
        <div class="topbar"><span data-width="${Math.max(2, Math.round((n / maxPath) * 100))}"></span></div>
      </div>
    </div>`;
        })
        .join("")
    : `<p class="muted">Nothing yet.</p>`;

  const chips = (rows, label) =>
    rows.length
      ? `<div class="tags">` +
        rows
          .map((r) => `<span class="tag">${escapeHtml(label === "referrer" ? r.referrer : r.country)} · ${r.n}</span>`)
          .join("") +
        `</div>`
      : `<p class="muted">Nothing recorded yet.</p>`;

  const rangeLink = (r, label) =>
    `<a class="range-link${r === s.rangeDays ? " active" : ""}" href="/admin?range=${r}">${label}</a>`;

  return html(
    PAGE_SHELL(
      "skyjrat — admin",
      `<header class="site-header">
  <nav class="nav container" aria-label="Primary">
    <a class="nav-logo" href="/">skyjrat<span class="accent-dot">.</span></a>
    <div class="nav-right">
      <span class="nav-badge">private</span>
      <button class="theme-toggle" id="theme-toggle" type="button" aria-label="Toggle color theme">
        <svg class="icon icon-sun" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
          <circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4 1.4-1.4"/>
        </svg>
        <svg class="icon icon-moon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>
        </svg>
      </button>
    </div>
  </nav>
</header>
<main id="main" class="admin-page">
  <section class="section">
    <div class="container">
      <h1 class="hero-h1">admin<span class="accent-dot">.</span></h1>
      <p class="muted">A private view of the public site. Each page load sends one same-origin request — the path, the day, a country code, and a coarse referrer bucket. No cookies, no visitor IPs, no third parties.</p>
    </div>
  </section>

  <section class="section">
    <div class="container">
      <div class="section-head">
        <h2 class="section-title">Traffic</h2>
        <div class="range-links" role="group" aria-label="Time range">${rangeLink(7, "7d")}${rangeLink(28, "28d")}${rangeLink(365, "1y")}</div>
      </div>
      <div class="card-grid stat-grid">
        <article class="card stat"><span class="stat-num">${s.total}</span><span class="stat-label">views · ${escapeHtml(rangeLabel)}</span></article>
        <article class="card stat"><span class="stat-num">${s.distinct}</span><span class="stat-label">pages viewed</span></article>
        <article class="card stat"><span class="stat-num">${s.allTime.n}</span><span class="stat-label">views all-time</span></article>
        <article class="card stat"><span class="stat-num stat-date">${s.allTime.first ? escapeHtml(fmtDay(s.allTime.first)) : "—"}</span><span class="stat-label">first view</span></article>
      </div>
      ${chart}
    </div>
  </section>

  <section class="section">
    <div class="container">
      <h2 class="section-title">Top pages</h2>
      ${topRows}
    </div>
  </section>

  <section class="section">
    <div class="container">
      <h2 class="section-title">Where it comes from</h2>
      <h3 class="mini-head">Referrers</h3>
      ${chips(s.referrers, "referrer")}
      <h3 class="mini-head">Countries</h3>
      ${chips(s.countries, "country")}
    </div>
  </section>

  <section class="section">
    <div class="container">
      <div class="hero-actions">
        <a class="btn btn-ghost" href="/">back to the site</a>
        <button class="btn btn-primary" id="logout" type="button">log out</button>
      </div>
    </div>
  </section>
</main>
<script nonce="${nonce}">
  // Apply data-height / data-width (chart bars, top-page bars) now that
  // the markup is in the DOM — keeps inline style= attributes out of the
  // page so the CSP can stay nonce-only.
  document.querySelectorAll(".bar[data-height]").forEach(function (el) {
    el.style.height = el.getAttribute("data-height") + "%";
  });
  document.querySelectorAll(".topbar span[data-width]").forEach(function (el) {
    el.style.width = el.getAttribute("data-width") + "%";
  });
  document.getElementById("logout").addEventListener("click", function () {
    fetch("/admin/logout", { method: "POST" }).then(function () { location.href = "/"; });
  });
  var t = document.getElementById("theme-toggle");
  if (t) {
    var root = document.documentElement;
    function syncThemeLabel() {
      t.setAttribute(
        "aria-label",
        root.getAttribute("data-theme") === "dark" ? "Switch to light theme" : "Switch to dark theme"
      );
    }
    t.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("theme", next); } catch (e) {}
      syncThemeLabel();
    });
    syncThemeLabel();
  }
</script>`,
      nonce
    )
  );
}

// ---------------------------------------------------------------------------
// Login / logout handlers
// ---------------------------------------------------------------------------

async function handleLogin(req, env) {
  const auth = getAuthConfig(env);
  if (!auth) {
    // PW_* bindings missing/invalid — fail loudly but say nothing useful.
    console.error("admin: PW_* bindings missing or invalid — refusing login");
    return json({ error: "admin panel is misconfigured" }, 503);
  }

  const ip = clientIp(req);

  if (await isRateLimited(env.DB, ip)) {
    return json({ error: "too many attempts — try again in 15 minutes" }, 429);
  }

  let password = "";
  try {
    password = String((await req.json()).password ?? "");
  } catch {
    // malformed body — treat as a failed attempt
  }
  if (password.length > MAX_PASSWORD_LEN) {
    password = password.slice(0, MAX_PASSWORD_LEN); // bound PBKDF2 cost
  }

  // Always verify (constant work), even for empty input.
  let ok = false;
  try {
    ok = await verifyPassword(password, auth);
  } catch (err) {
    console.error("password check failed:", err);
    return json({ error: "internal error — try again later" }, 500);
  }

  if (!ok) {
    await env.DB
      .prepare("INSERT INTO login_attempts (ip, ts) VALUES (?, ?)")
      .bind(ip, Date.now())
      .run();
    return json({ error: "wrong password" }, 401);
  }

  await env.DB.prepare("DELETE FROM login_attempts WHERE ip = ?").bind(ip).run();

  const token = await issueSession(env.DB);
  // Response.redirect() returns immutable headers, so build the 302 manually
  // to attach the session cookie.
  return new Response(null, {
    status: 302,
    headers: {
      location: new URL("/admin", req.url).href,
      "set-cookie": `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL_SEC}`,
    },
  });
}

// ---------------------------------------------------------------------------
// Admin panel router
// ---------------------------------------------------------------------------

async function handleAdmin(req, url, env, nonce) {
  const p = url.pathname;

  if (!env.DB) {
    console.error("admin: env.DB binding is missing");
    return json({ error: "admin panel is unavailable (database binding missing)" }, 503);
  }
  await ensureSchema(env.DB);

  if (p === "/admin/login" && req.method === "GET") return loginPage(undefined, nonce);
  if (p === "/admin/login" && req.method === "HEAD") {
    // Headers-only, as HEAD promises; the body would be dropped anyway.
    return new Response(null, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
  }
  // `await` matters: a bare `return promise` inside try/catch does not
  // trigger the catch when the promise rejects.
  if (p === "/admin/login" && req.method === "POST") return await handleLogin(req, env);

  if (p === "/admin/logout" && req.method === "POST") {
    const token = readSessionCookie(req);
    if (token) {
      await env.DB
        .prepare("DELETE FROM sessions WHERE token = ?")
        .bind(await hashToken(token))
        .run();
    }
    return new Response(null, {
      status: 302,
      headers: {
        location: new URL("/", req.url).href,
        "set-cookie": "sid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
      },
    });
  }

  const token = await getSessionToken(req, env.DB);
  if (!token) return Response.redirect(new URL("/admin/login", url), 302);
  if (p === "/admin" || p === "/admin/") {
    const stats = await fetchStats(env.DB, url.searchParams.get("range"));
    return adminPage(stats, nonce);
  }
  return new Response("Not found", { status: 404 });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const nonce = nonceForRequest(); // fresh per request — see buildCSP()

    // www is a redirector, not a host: everything on www.skyjrat.com
    // permanently 301s to the apex, path and query preserved. The apex is
    // the canonical URL (og:url, robots.txt, analytics rows) — no page is
    // ever served from www, so it can't double-count in the dashboard.
    if (url.hostname === "www.skyjrat.com") {
      url.hostname = "skyjrat.com";
      return withSecurityHeaders(
        new Response(null, { status: 301, headers: { location: url.toString() } }),
        nonce
      );
    }

    const p = url.pathname;

    // Legacy /hub name: 301 to the matching /admin path (path tail and query
    // preserved), so old bookmarks and shared dashboard links keep working.
    if (p === "/hub" || p.startsWith("/hub/")) {
      const to = new URL("/admin" + p.slice(4), url);
      to.search = url.search;
      return withSecurityHeaders(
        new Response(null, { status: 301, headers: { location: to.toString() } }),
        nonce
      );
    }

    const isAdmin = p === "/admin" || p.startsWith("/admin/");

    let res;
    try {
      if (isAdmin) {
        res = await handleAdmin(req, url, env, nonce);
      } else if (p === "/track") {
        res = await handleTrack(req, env);
      } else if (p === "/contact") {
        res = await handleContact(req, env);
      } else if (req.method !== "GET" && req.method !== "HEAD") {
        // Static assets are read-only; don't forward writes to the platform.
        res = new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
      } else if (!env.ASSETS) {
        console.error("public: env.ASSETS binding is missing");
        res = new Response("internal error (assets binding missing)", { status: 500 });
      } else {
        // Public site: straight to the static assets platform. The platform
        // caches these; the Worker itself does no work beyond forwarding —
        // except for HTML, which is rewritten to inject the shared theme
        // and /track snippets and stamp this request's CSP nonce (see
        // injectStaticSnippets() / injectNonce()).
        res = await env.ASSETS.fetch(req);
        const type = res.headers.get("content-type") || "";
        if (req.method === "GET" && type.includes("text/html")) {
          const stamped = injectNonce(injectStaticSnippets(await res.text(), nonce), nonce);
          res = new Response(stamped, {
            status: res.status,
            statusText: res.statusText,
            headers: res.headers,
          });
        }
      }
    } catch (err) {
      // Never echo exception details to clients — log them here.
      console.error(`${req.method} ${p} failed:`, err);
      res = isAdmin
        ? json({ error: "internal error — try again later" }, 500)
        : new Response("Internal error", { status: 500 });
    }

    return withSecurityHeaders(res, nonce);
  },
};

// Named exports for unit tests (test/worker.test.js). The default export
// above remains the Worker's fetch handler; these are pure helpers plus
// the session functions exercised against a fake D1.
export {
  base64url,
  base64urlToBytes,
  bucketReferrer,
  buildCSP,
  buildSeries,
  escapeHtml,
  fmtDay,
  getAuthConfig,
  getSessionToken,
  hashToken,
  inBurst,
  injectNonce,
  injectStaticSnippets,
  issueSession,
  validateContact,
  normalizeTrackPath,
  trackAllowed,
  verifyPassword,
};
