/* =====================================================================
   skyjrat — personal site (dynamic)

   One Worker serves everything:
     www            → 301 to the apex (www.skyjrat.com is a redirector only)
     /              → home page shell (static asset) with projects/writing
                      rendered from D1
     /posts/<slug>  → post pages rendered from D1 (Markdown bodies)
     /feed.xml, /sitemap.xml → generated from published posts in D1
     /css, /js…     → static assets
     /images/<key>  → uploaded post images, served from R2
     (unknown)      → styled 404 page (asset, via not_found_handling)
     /admin         → private admin hub (session required)
     /admin/traffic → analytics dashboard
     /admin/login   → password login (public form, rate-limited)
     /admin/logout  → ends the session
     /admin/projects, /admin/posts → projects/posts CRUD
     /admin/images  → image upload endpoint for the post editor
     /hub           → legacy name — 301-redirects to the matching /admin path
     /track         → privacy-friendly view tracking (public pixel, flood-valved)
     /contact       → contact form endpoint (Email Sending binding)

   `run_worker_first` routes *all* requests through this Worker first so it
   can attach security headers to public responses too (see
   withSecurityHeaders). Content pages (/, /posts/*, /feed.xml,
   /sitemap.xml) render from D1 and return 503 if the database binding
   is missing; other public requests are forwarded to the static-assets
   binding.

   Private area protection (defense layers):
     1. PBKDF2-SHA-512 password, checked in the Worker — salt/iterations/
        digest arrive as bindings (PW_*), never shipped to the browser
     2. brute-force rate limiting per trusted edge IP (D1)
     3. SHA-256-hashed session tokens in D1 (raw tokens never stored),
        HttpOnly+Secure+SameSite=Strict cookie
        with a 30-day expiry
   Everything under /admin is unreachable without a valid session; the
   admin pages are produced by code, not exposed as files.

   ===================================================================== */

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

import { escapeHtml, isSafeUrl, renderMarkdown } from "./assets/js/markdown.js";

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
// History note: an earlier version stored a password hash as a constant
// in this (public) repository. Treat any password that was ever committed
// as compromised and rotate it via the secrets.

const MAX_PASSWORD_LEN = 256; // bounds PBKDF2 CPU cost on the login endpoint
const CONTACT_MAX_BODY_BYTES = 8192; // a valid form posts ~5 KB at most
const LOGIN_MAX_BODY_BYTES = 4096; // a password is at most 256 characters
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
  // Site content (Phase 1). projects.tags is comma-separated text.
  // posts.status is 'draft' or 'published'; posts.body is Markdown.
  "CREATE TABLE IF NOT EXISTS projects (slug TEXT PRIMARY KEY, title TEXT NOT NULL, blurb TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '', url TEXT NOT NULL, sort_order INTEGER NOT NULL DEFAULT 0, visible INTEGER NOT NULL DEFAULT 1, updated_at INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS posts (slug TEXT PRIMARY KEY, title TEXT NOT NULL, excerpt TEXT NOT NULL DEFAULT '', date TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, tags TEXT NOT NULL DEFAULT '')",
  // One-row marker so ensureSeed() runs its seed inserts exactly once per
  // database — deleting every project/post later must not resurrect them.
  "CREATE TABLE IF NOT EXISTS seeded (id INTEGER PRIMARY KEY CHECK (id = 1))",
  // Login audit log (separate from login_attempts, which is pruned after
  // 15 minutes for rate limiting): every attempt, success or failure,
  // with the IP and the coarse city/country the edge reported. Pruned
  // to 90 days on each recorded attempt.
  "CREATE TABLE IF NOT EXISTS login_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, ts INTEGER NOT NULL, success INTEGER NOT NULL, country TEXT NOT NULL DEFAULT '-', city TEXT NOT NULL DEFAULT '-')",
  "CREATE INDEX IF NOT EXISTS idx_login_events_ts ON login_events (ts)",
  // IPs blocked from the admin area (login + authenticated pages).
  // Blocking also revokes that IP's live sessions.
  "CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, created_at INTEGER NOT NULL)",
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
  if (ok) {
    await ensurePostTagsColumn(db);
    await ensureSessionsIpColumn(db);
  }
}

// Migration for databases created before sessions recorded the IP
// that created them (needed to list/revoke sessions per IP).
async function ensureSessionsIpColumn(db) {
  try {
    const info = await db.prepare("PRAGMA table_info(sessions)").all();
    if (!(info.results || []).some((r) => r.name === "ip")) {
      await db.prepare("ALTER TABLE sessions ADD COLUMN ip TEXT NOT NULL DEFAULT ''").run();
    }
  } catch (err) {
    console.error("sessions.ip migration failed:", err);
  }
}

// Migration for databases created before posts had a tags column:
// CREATE TABLE IF NOT EXISTS is a no-op on existing tables, so add the
// column explicitly when PRAGMA says it's missing. Runs once per isolate
// via the schemaReady gate above.
async function ensurePostTagsColumn(db) {
  try {
    const info = await db.prepare("PRAGMA table_info(posts)").all();
    if (!(info.results || []).some((r) => r.name === "tags")) {
      await db.prepare("ALTER TABLE posts ADD COLUMN tags TEXT NOT NULL DEFAULT ''").run();
    }
  } catch (err) {
    console.error("posts.tags migration failed:", err);
  }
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

// Read a JSON request body, refusing payloads over maxBytes before
// parsing — an oversized body should cost a 413, not a parse. Returns
// { body } on success or { error: 400 | 413 } otherwise.
async function readJsonLimited(req, maxBytes) {
  if (!req.body) return { error: 400 };
  const reader = req.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* already closed */ }
        return { error: 413 };
      }
      chunks.push(value);
    }
  } catch {
    return { error: 400 };
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try {
    return { body: JSON.parse(new TextDecoder().decode(bytes)) };
  } catch {
    return { error: 400 };
  }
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

async function issueSession(db, ip = "") {
  const token = randomToken();
  const now = Date.now();
  await db
    .prepare("INSERT INTO sessions (token, created_at, expires_at, ip) VALUES (?, ?, ?, ?)")
    .bind(await hashToken(token), now, now + SESSION_TTL_SEC * 1000, ip)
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
// Login audit + IP blocking
// ---------------------------------------------------------------------------

// Coarse location from the edge headers only (city + country, no
// coordinates). '-' when the edge provides nothing. Values are
// sanitised before storage; rendering escapes them again.
function clientLocation(req) {
  const clean = (v, max) => {
    const s = typeof v === "string" ? v.replace(/[\u0000-\u0020\u007f]/g, " ").trim() : "";
    return s ? s.slice(0, max) : "-";
  };
  return { country: clean(req.headers.get("CF-IPCountry"), 8), city: clean(req.headers.get("CF-IPCity"), 64) };
}

// IPv4 (octets checked) or IPv6 (hex + colons, optional IPv4 tail).
// Loose on purpose — this only guards the admin's own block list
// against junk rows, not a network-boundary decision.
function isValidIp(ip) {
  if (typeof ip !== "string" || !ip || ip.length > 45) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip.split(".").every((o) => Number(o) <= 255);
  return ip.includes(":") && /^[0-9a-fA-F:]+(\.[0-9a-fA-F]+)*$/.test(ip);
}

// Audit-log one login attempt. Best-effort: a logging failure must
// never break the login itself. Prunes events older than 90 days.
async function recordLoginEvent(db, ip, success, req) {
  try {
    const { country, city } = clientLocation(req);
    await db
      .prepare("INSERT INTO login_events (ip, ts, success, country, city) VALUES (?, ?, ?, ?, ?)")
      .bind(ip, Date.now(), success ? 1 : 0, country, city)
      .run();
    await db.prepare("DELETE FROM login_events WHERE ts < ?").bind(Date.now() - 90 * 86400000).run();
  } catch (err) {
    console.error("login event recording failed:", err);
  }
}

async function isBlocked(db, ip) {
  const row = await db.prepare("SELECT 1 AS ok FROM blocked_ips WHERE ip = ?").bind(ip).first();
  return !!row;
}

// Block an IP and revoke any live sessions it holds, so a block takes
// effect immediately rather than at next login.
async function blockIp(db, ip) {
  await db.prepare("INSERT OR REPLACE INTO blocked_ips (ip, created_at) VALUES (?, ?)").bind(ip, Date.now()).run();
  await db.prepare("DELETE FROM sessions WHERE ip = ?").bind(ip).run();
}

async function unblockIp(db, ip) {
  await db.prepare("DELETE FROM blocked_ips WHERE ip = ?").bind(ip).run();
}

async function fetchLoginEvents(db) {
  const [eventsRes, sessionsRes, blockedRes] = await Promise.all([
    db.prepare("SELECT id, ip, ts, success, country, city FROM login_events ORDER BY ts DESC, id DESC LIMIT 100").all(),
    db.prepare("SELECT token, ip, created_at, expires_at FROM sessions WHERE expires_at > ? ORDER BY created_at DESC LIMIT 50").bind(Date.now()).all(),
    db.prepare("SELECT ip, created_at FROM blocked_ips ORDER BY created_at DESC").all(),
  ]);
  return { events: eventsRes.results || [], sessions: sessionsRes.results || [], blocked: blockedRes.results || [] };
}

function fmtTs(ts) {
  return new Date(ts).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function locationLabel(country, city) {
  return city && city !== "-" ? `${city}, ${country}` : country;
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

// Cache-busting: HTML references /css/styles.css?v=<deploy> and
// /js/*.js?v=<deploy>, so each deploy's assets are a fresh edge-cache
// entry (the default cache key includes the query string) and no manual
// purge is needed after a push. CI passes --var ASSET_VERSION:$GITHUB_SHA;
// local dev falls back to "dev".
function assetVersion(env) {
  return typeof env?.ASSET_VERSION === "string" && env.ASSET_VERSION ? env.ASSET_VERSION : "dev";
}

function versionAssetUrls(htmlText, version) {
  return htmlText.replace(
    /(href|src)="(?:\/?)(css\/styles\.css|js\/main\.js|js\/markdown\.js)"/g,
    (m, attr, path) => `${attr}="/${path}?v=${version}"`
  );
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

// Validate a contact submission. Returns trimmed values, or a per-field
// `errors` map (name/email/message) so the form can show each problem
// under its own input. CR/LF are rejected in name/email (header-injection
// guard) and lengths are bounded before the values reach an email
// subject/body.
function validateContact(body) {
  if (!body || typeof body !== "object") return { ok: false, errors: {}, error: "invalid request" };
  const { name, email, message } = body;
  const cleanName = typeof name === "string" ? name.trim() : "";
  const cleanEmail = typeof email === "string" ? email.trim() : "";
  const cleanMessage = typeof message === "string" ? message.trim() : "";
  const errors = {};
  if (typeof name !== "string" || !cleanName || cleanName.length > 80 || /[\r\n]/.test(cleanName)) {
    errors.name = "please enter your name";
  }
  if (
    typeof email !== "string" ||
    !cleanEmail ||
    cleanEmail.length > 254 ||
    /[\r\n]/.test(cleanEmail) ||
    !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(cleanEmail)
  ) {
    errors.email = "please enter a valid email address";
  }
  if (typeof message !== "string" || !cleanMessage || cleanMessage.length > 4000) {
    errors.message = "please enter a message (up to 4000 characters)";
  }
  if (Object.keys(errors).length) return { ok: false, errors };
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
  const parsed = await readJsonLimited(req, CONTACT_MAX_BODY_BYTES);
  if (parsed.error === 413) return json({ error: "message too large" }, 413);
  if (parsed.error) return json({ error: "invalid request" }, 400);
  const body = parsed.body;
  // Honeypot: a filled hidden field means a bot. Pretend success so it
  // learns nothing, and send nothing.
  if (typeof body?.website === "string" && body.website.trim() !== "") {
    return json({ ok: true });
  }
  const valid = validateContact(body);
  if (!valid.ok) {
    // Keep the top-level `error` (first field, in form order) for any
    // caller that only reads one message; `errors` carries all of them.
    const first = valid.errors.name || valid.errors.email || valid.errors.message || valid.error || "invalid request";
    return json({ error: first, errors: valid.errors || {} }, 400);
  }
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
  const rangeDays = [1, 7, 28, 365].includes(Number(rangeParam)) ? Number(rangeParam) : 28;
  const since = Date.now() - rangeDays * 86400000;
  // The 24-hour view buckets by hour instead of by day.
  const seriesSql =
    rangeDays === 1
      ? "SELECT strftime('%Y-%m-%d %H:00', ts / 1000, 'unixepoch') AS d, COUNT(*) AS n FROM pageviews WHERE ts >= ? GROUP BY d ORDER BY d"
      : "SELECT date(ts / 1000, 'unixepoch') AS d, COUNT(*) AS n FROM pageviews WHERE ts >= ? GROUP BY d ORDER BY d";

  const [dailyRes, totalRow, distinctRow, topRes, refRes, countryRes, allTimeRow] =
    await Promise.all([
      db.prepare(seriesSql).bind(since).all(),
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

// Same idea for the 24-hour view: 24 hourly buckets (UTC), keys
// formatted "YYYY-MM-DD HH:00" to match the strftime query above.
function buildHourlySeries(hourly) {
  const byHour = new Map(hourly.map((r) => [r.d, Number(r.n)]));
  const hours = [];
  const now = Date.now();
  for (let i = 23; i >= 0; i--) {
    const iso = new Date(now - i * 3600000).toISOString();
    const key = `${iso.slice(0, 10)} ${iso.slice(11, 13)}:00`;
    hours.push({ d: key, n: byHour.get(key) || 0 });
  }
  return hours;
}

function fmtDay(ts) {
  return new Date(ts).toISOString().slice(0, 10);
}

// ---------------------------------------------------------------------------
// Content — projects & posts, rendered by the Worker from D1
// ---------------------------------------------------------------------------

// Seed content, inserted once (guarded by the `seeded` marker table) so a
// fresh database still shows the site on first deploy. Edit via the admin
// panel once CRUD lands (Phases 2–3); these constants are the initial
// state, not an ongoing source of truth.
const SEED_PROJECTS = [
  {
    slug: "this-site",
    title: "This site",
    blurb:
      "The page you are on: one Cloudflare Worker, zero dependencies, zero build steps. A public site, a private admin panel, self-hosted analytics, and hand-written everything.",
    tags: "Cloudflare Workers, D1, No frameworks",
    url: "https://github.com/skyjrat/personal-site",
    sort_order: 0,
    visible: 1,
  },
];

const SEED_POSTS = [
  {
    slug: "hello",
    title: "Hello, and why this site is built by hand",
    excerpt:
      "No frameworks, no build step, one Worker. A note on how this site is made, and what the analytics actually measure.",
    date: "2026-12-01",
    status: "published",
    tags: "meta, cloudflare",
    body: [
      "This is post number one on a rebuilt site. Everything you are reading — the pages, the theme, the private admin panel, even the analytics — is served by one Cloudflare Worker and a few thousand lines of hand-written HTML, CSS, and JavaScript.",
      "I keep running into the same problem with personal sites: they rot. A framework gets upgraded, a build script breaks, a dependency quietly pulls in a script nobody asked for. So this rebuild has a different contract — no frameworks, no build step, and no runtime dependencies. Everything is plain code I can read, with no black boxes.",
      "On the public side there is the projects list, this writing section, an About note, and a contact form. Behind the password there is an admin hub — a traffic dashboard plus the projects and writing, all managed from one place.",
      "The analytics are deliberately boring. No cookies, no visitor IPs, no third parties. Each home, post, or 404 page load sends one same-origin request:",
      "```js\nfetch(\"/track\", {\n  method: \"POST\",\n  body: JSON.stringify({ p: location.pathname, r: document.referrer || \"\" }),\n  keepalive: true,\n});\n```",
      "The worker stores the path, a timestamp, a country code from the edge, and a coarse referrer bucket — such as `github`, `search`, `hacker news`, or `direct` — and throws the raw referrer away. It knows that a page was looked at, and roughly where it was linked from. It does not know who.",
      "That is enough to answer the only question a personal site really has: did the link actually send anyone here, and which pages do people open?",
    ].join("\n\n"),
  },
];

// No per-isolate flag here: the `seeded` marker row is the source of
// truth, so a fresh database is seeded on its first request even in a
// long-lived isolate. INSERT OR IGNORE makes concurrent first requests
// safe (duplicate seed rows are ignored, and the marker insert is too).
async function ensureSeed(db) {
  try {
    const done = await db.prepare("SELECT 1 AS ok FROM seeded WHERE id = 1").first();
    if (done) return; // already seeded
    // The marker is written only after the seed rows land (see below):
    // setting it first would permanently suppress a retry if an insert
    // failed midway. INSERT OR IGNORE makes concurrent first requests
    // safe either way.
    const now = Date.now();
    for (const pr of SEED_PROJECTS) {
      await db
        .prepare("INSERT OR IGNORE INTO projects (slug, title, blurb, tags, url, sort_order, visible, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(pr.slug, pr.title, pr.blurb, pr.tags, pr.url, pr.sort_order, pr.visible, now)
        .run();
    }
    for (const po of SEED_POSTS) {
      await db
        .prepare("INSERT OR IGNORE INTO posts (slug, title, excerpt, date, body, status, created_at, updated_at, tags) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(po.slug, po.title, po.excerpt, po.date, po.body, po.status, now, now, po.tags || "")
        .run();
    }
    await db.prepare("INSERT OR IGNORE INTO seeded (id) VALUES (1)").run();
  } catch (err) {
    console.error("seed failed:", err);
  }
}

// Last good renders, served stale if D1 fails (better than a 500 during an
// outage). Always stored pre-injection so the CSP nonce stays fresh.
let homeCache = null; // { html, at }
const postCache = new Map(); // slug -> { post, prev, next }

// ---------------------------------------------------------------------------
function readingMinutes(body) {
  const words = String(body ?? "")
    .replace(/```[\s\S]*?(```|$)/g, " ")
    .split(/\s+/)
    .filter(Boolean).length;
  return Math.max(1, Math.ceil(words / 200));
}

function formatPostDate(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso || "");
  if (!m) return iso || "";
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return iso;
  return `${day} ${months[month - 1]} ${m[1]}`;
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

// Tab icon: a 16x16 pixel-art rat face — pink ears and nose, pointed
// muzzle, whiskers — on the plum square, inlined as a data: URI so it
// costs no extra request. Static HTML files carry the same literal
// (they can't reference this constant).
const FAVICON_LINK = `<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Crect width='16' height='16' fill='%2356264e'/%3E%3Crect x='2' y='1' width='2' height='1' fill='%23ffffff'/%3E%3Crect x='12' y='1' width='2' height='1' fill='%23ffffff'/%3E%3Crect x='1' y='2' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='2' y='2' width='2' height='1' fill='%23e88bb0'/%3E%3Crect x='4' y='2' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='11' y='2' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='12' y='2' width='2' height='1' fill='%23e88bb0'/%3E%3Crect x='14' y='2' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='1' y='3' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='2' y='3' width='2' height='1' fill='%23e88bb0'/%3E%3Crect x='4' y='3' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='11' y='3' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='12' y='3' width='2' height='1' fill='%23e88bb0'/%3E%3Crect x='14' y='3' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='1' y='4' width='14' height='1' fill='%23ffffff'/%3E%3Crect x='1' y='5' width='14' height='1' fill='%23ffffff'/%3E%3Crect x='2' y='6' width='3' height='1' fill='%23ffffff'/%3E%3Crect x='5' y='6' width='1' height='1' fill='%2356264e'/%3E%3Crect x='6' y='6' width='5' height='1' fill='%23ffffff'/%3E%3Crect x='11' y='6' width='1' height='1' fill='%2356264e'/%3E%3Crect x='12' y='6' width='2' height='1' fill='%23ffffff'/%3E%3Crect x='2' y='7' width='2' height='1' fill='%23ffffff'/%3E%3Crect x='4' y='7' width='2' height='1' fill='%2356264e'/%3E%3Crect x='6' y='7' width='4' height='1' fill='%23ffffff'/%3E%3Crect x='10' y='7' width='2' height='1' fill='%2356264e'/%3E%3Crect x='12' y='7' width='2' height='1' fill='%23ffffff'/%3E%3Crect x='3' y='8' width='10' height='1' fill='%23ffffff'/%3E%3Crect x='2' y='9' width='12' height='1' fill='%23ffffff'/%3E%3Crect x='1' y='10' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='3' y='10' width='10' height='1' fill='%23ffffff'/%3E%3Crect x='14' y='10' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='3' y='11' width='10' height='1' fill='%23ffffff'/%3E%3Crect x='2' y='12' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='4' y='12' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='5' y='12' width='2' height='1' fill='%23fdf3e3'/%3E%3Crect x='7' y='12' width='2' height='1' fill='%23e88bb0'/%3E%3Crect x='9' y='12' width='2' height='1' fill='%23fdf3e3'/%3E%3Crect x='11' y='12' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='13' y='12' width='1' height='1' fill='%23ffffff'/%3E%3Crect x='6' y='13' width='4' height='1' fill='%23ffffff'/%3E%3Crect x='7' y='14' width='2' height='1' fill='%23ffffff'/%3E%3C/svg%3E" />`;

const PAGE_SHELL = (title, body, nonce, env) => versionAssetUrls(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>${escapeHtml(title)}</title>
  <meta name="robots" content="noindex, nofollow" />
  ${FAVICON_LINK}
  <link rel="stylesheet" href="/css/styles.css" />
  ${THEME_SCRIPT(nonce)}
</head>
<body>
${body}
</body>
</html>`, assetVersion(env));

function loginPage(error, nonce, env) {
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
      nonce,
      env
    )
  );
}


// Shared admin chrome: every admin page gets the same header (Hub,
// Traffic, Projects, Writing, theme toggle, form-based logout) so the
// layout lines up no matter which section you're in.
function adminHeader(nonce, active) {
  const nav = (href, label) =>
    `<a class="nav-links-a"${href === active ? ' aria-current="page"' : ""} href="${href}">${label}</a>`;
  return `<header class="site-header">
  <nav class="nav container" aria-label="Primary">
    <div class="nav-brand">
      <a class="nav-logo" href="/">skyjrat<span class="accent-dot">.</span></a>
      <button class="theme-toggle" id="theme-toggle" type="button" aria-label="Toggle color theme">
        <svg class="icon icon-sun" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
          <circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4 1.4m11.4 11.4 1.4 1.4"/>
        </svg>
        <svg class="icon icon-moon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>
        </svg>
      </button>
    </div>
    <div class="nav-right">
      <span class="nav-badge">private</span>
      ${nav("/admin", "Hub")}
      ${nav("/admin/traffic", "Traffic")}
      ${nav("/admin/logins", "Logins")}
      ${nav("/admin/projects", "Projects")}
      ${nav("/admin/posts", "Writing")}
      <form method="post" action="/admin/logout" class="inline-form"><button class="btn btn-ghost" type="submit">log out</button></form>
    </div>
  </nav>
</header>`;
}

const THEME_TOGGLE_SCRIPT = (nonce) => `<script nonce="${nonce}">
  var t = document.getElementById("theme-toggle");
  if (t) {
    var root = document.documentElement;
    function syncThemeLabel() {
      t.setAttribute(
        "aria-label",
        root.getAttribute("data-theme") === "dark" ? "Switch to light theme" : "Switch to dark theme"
      );
      t.setAttribute("aria-pressed", String(root.getAttribute("data-theme") === "dark"));
    }
    t.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("theme", next); } catch (e) {}
      syncThemeLabel();
    });
    syncThemeLabel();
  }
</script>`;

function adminPage(s, nonce, env) {
  const hourly = s.rangeDays === 1;
  const series = hourly ? buildHourlySeries(s.daily) : buildSeries(s.daily, s.rangeDays);
  const maxDay = Math.max(1, ...series.map((d) => d.n));
  const rangeLabel = hourly ? "24 hours" : s.rangeDays === 365 ? "1 year" : s.rangeDays + " days";
  const plural = (n) => (n === 1 ? "" : "s");
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  // "2026-12-19" -> "19 Dec"; "2026-12-19 14:00" -> "19 Dec, 14:00".
  const bucketLabel = (d) =>
    `${d.slice(8, 10)} ${MONTHS[Number(d.slice(5, 7)) - 1]}${hourly ? `, ${d.slice(11, 16)}` : ""}`;
  const axisLabel = (d) => (hourly ? d.slice(11, 16) : bucketLabel(d));

  // The bars are decorative (aria-hidden): exact values live in a
  // visually-hidden data table, so screen-reader and keyboard users get
  // the numbers — and it still reads correctly with JS off, since the
  // table is server-rendered. Sighted users get the same numbers
  // visibly: per-bar values where bars are wide enough (<= 28), plus
  // a peak/average line and axis ticks on every range.
  const chartTable =
    s.total > 0
      ? `<table class="visually-hidden"><caption>${hourly ? "Views by hour (UTC)" : "Daily views by day (UTC)"}</caption><thead><tr><th scope="col">${hourly ? "Hour" : "Day"}</th><th scope="col">Views</th></tr></thead><tbody>` +
        series
          .map((d) => `<tr><th scope="row">${d.d}</th><td>${d.n}</td></tr>`)
          .join("") +
        `</tbody></table>`
      : "";

  const peak = series.reduce((best, d) => (d.n > best.n ? d : best), series[0] ?? { d: "", n: 0 });
  const avg = series.length ? (s.total / series.length).toFixed(1) : "0.0";
  const axisTicks = [...new Set([0, Math.floor(series.length / 3), Math.floor((2 * series.length) / 3), series.length - 1])]
    .filter((i) => i >= 0 && i < series.length)
    .map((i) => `<span>${escapeHtml(axisLabel(series[i].d))}</span>`)
    .join("");

  const chart =
    s.total > 0
      ? `<div class="chart-wrap">
        <p class="chart-meta">peak ${peak.n} view${plural(peak.n)} · ${escapeHtml(bucketLabel(peak.d))} · average ${avg} view${plural(Number(avg))}${hourly ? "/hour" : "/day"} · UTC</p>
        <div class="chart${s.rangeDays > 90 ? " narrow" : " values"}" aria-hidden="true">` +
        series
          .map(
            (d) =>
              `<div class="bar" data-height="${Math.max(2, Math.round((d.n / maxDay) * 100))}" data-value="${d.n}" title="${escapeHtml(bucketLabel(d.d))} — ${d.n} view${plural(d.n)}"></div>`
          )
          .join("") +
        `</div>
        <div class="chart-axis" aria-hidden="true">${axisTicks}</div>
        <p class="chart-legend">${hourly ? "hourly" : "daily"} views · ${escapeHtml(rangeLabel)} · UTC</p>${chartTable}</div>`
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

  // Empty-state wording differs: referrer buckets are always recorded
  // (defaulting to "direct"), so an empty referrer list means no views
  // at all — but views can exist with no country data (e.g. local dev,
  // where the edge never sets CF-IPCountry), so say so plainly.
  const chips = (rows, label, emptyText) =>
    rows.length
      ? `<div class="tags">` +
        rows
          .map((r) => `<span class="tag">${escapeHtml(label === "referrer" ? r.referrer : r.country)} · ${r.n}</span>`)
          .join("") +
        `</div>`
      : `<p class="muted">${emptyText}</p>`;

  const rangeLink = (r, label) =>
    `<a class="range-link${r === s.rangeDays ? " active" : ""}" href="/admin/traffic?range=${r}">${label}</a>`;

  return html(
    PAGE_SHELL(
      "skyjrat — traffic",
      `${adminHeader(nonce, "/admin/traffic")}
<main id="main" class="admin-page">
  <section class="section">
    <div class="container">
      <h1 class="hero-h1">Traffic<span class="accent-dot">.</span></h1>
      <p class="muted">A private view of the public site. Each page load sends one same-origin request — the path, a timestamp, a country code, and a coarse referrer bucket. No cookies, no visitor IPs, no third parties.</p>
    </div>
  </section>

  <section class="section">
    <div class="container">
      <div class="section-head">
        <h2 class="section-title">Traffic</h2>
        <div class="range-links" role="group" aria-label="Time range">${rangeLink(1, "24h")}${rangeLink(7, "7d")}${rangeLink(28, "28d")}${rangeLink(365, "1y")}</div>
      </div>
      <div class="card-grid stat-grid">
        <article class="card stat"><span class="stat-num">${s.total}</span><span class="stat-label">views · ${escapeHtml(rangeLabel)}</span></article>
        <article class="card stat"><span class="stat-num">${s.distinct}</span><span class="stat-label">pages viewed · ${escapeHtml(rangeLabel)}</span></article>
        <article class="card stat"><span class="stat-num">${s.allTime.n}</span><span class="stat-label">views · last 12 months</span></article>
        <article class="card stat"><span class="stat-num stat-date">${s.allTime.first ? escapeHtml(fmtDay(s.allTime.first)) : "—"}</span><span class="stat-label">first retained view</span></article>
      </div>
      ${chart}
    </div>
  </section>

  <section class="section">
    <div class="container">
      <h2 class="section-title">Top pages <span class="muted">· ${escapeHtml(rangeLabel)}</span></h2>
      ${topRows}
    </div>
  </section>

  <section class="section">
    <div class="container">
      <h2 class="section-title">Where it comes from <span class="muted">· ${escapeHtml(rangeLabel)}</span></h2>
      <h3 class="mini-head">Referrers</h3>
      ${chips(s.referrers, "referrer", "Nothing recorded yet.")}
      <h3 class="mini-head">Countries</h3>
      ${chips(s.countries, "country", "No country data yet.")}
    </div>
  </section>

  <section class="section">
    <div class="container">
      <div class="hero-actions">
        <a class="btn btn-ghost" href="/admin">← admin hub</a>
        <a class="btn btn-ghost" href="/">back to the site</a>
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
</script>
${THEME_TOGGLE_SCRIPT(nonce)}`,
      nonce,
      env
    )
  );
}

// ---------------------------------------------------------------------------
// Projects admin (Phase 2) — CRUD behind the existing session gate in
// handleAdmin(). Plain HTML form POSTs with 303 redirects (works with
// JS off); all validation is server-side, slugs are immutable once
// created, and only http(s) project URLs are accepted.
// ---------------------------------------------------------------------------

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function slugify(title) {
  return String(title || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function validateProject(data, { isNew = true } = {}) {
  const fields = {
    title: String(data.title ?? "").trim(),
    slug: String(data.slug ?? "").trim().toLowerCase(),
    blurb: String(data.blurb ?? "").trim(),
    tags: String(data.tags ?? "").trim(),
    url: String(data.url ?? "").trim(),
    sort_order: String(data.sort_order ?? "").trim(),
    visible: ["on", "1", "true", "yes"].includes(String(data.visible ?? "").toLowerCase()),
  };
  const errors = [];
  if (!fields.title) errors.push("Title is required.");
  else if (fields.title.length > 120) errors.push("Title must be 120 characters or fewer.");
  if (isNew && !fields.slug) fields.slug = slugify(fields.title);
  if (!SLUG_RE.test(fields.slug)) {
    errors.push("Slug must start with a letter or number and contain only lowercase letters, numbers, hyphens, or underscores (max 64 characters).");
  }
  if (!fields.blurb) errors.push("Blurb is required.");
  else if (fields.blurb.length > 1000) errors.push("Blurb must be 1000 characters or fewer.");
  const tags = fields.tags.split(",").map((t) => t.trim()).filter(Boolean);
  if (fields.tags.length > 200) errors.push("Tags must be 200 characters or fewer.");
  if (tags.some((t) => t.length > 40)) errors.push("Each tag must be 40 characters or fewer.");
  if (!fields.url) errors.push("URL is required.");
  else if (fields.url.length > 500 || !/^https?:\/\//i.test(fields.url) || !isSafeUrl(fields.url)) {
    errors.push("URL must be a full http:// or https:// address.");
  }
  let sortOrder = 0;
  if (fields.sort_order) {
    if (!/^\d+$/.test(fields.sort_order) || Number(fields.sort_order) > 9999) {
      errors.push("Sort order must be a whole number from 0 to 9999.");
    } else sortOrder = Number(fields.sort_order);
  }
  if (errors.length) return { ok: false, errors, fields };
  return {
    ok: true,
    fields,
    value: { title: fields.title, slug: fields.slug, blurb: fields.blurb, tags: tags.join(", "), url: fields.url, sort_order: sortOrder, visible: fields.visible },
  };
}

async function listProjects(env) {
  const res = await env.DB.prepare(
    "SELECT slug, title, blurb, tags, url, sort_order, visible, updated_at FROM projects ORDER BY sort_order ASC, slug ASC"
  ).all();
  return res.results || [];
}

async function getProject(env, slug) {
  return env.DB.prepare(
    "SELECT slug, title, blurb, tags, url, sort_order, visible, updated_at FROM projects WHERE slug = ?"
  ).bind(slug).first();
}

function adminShell(title, body, nonce, active, env) {
  return html(PAGE_SHELL(title, `${adminHeader(nonce, active)}
<main id="main" class="admin-page">
  <section class="section"><div class="container">
${body}
  </div></section>
</main>
${THEME_TOGGLE_SCRIPT(nonce)}`, nonce, env));
}

function projectsListPage(rows, nonce, env) {
  const items = rows.length
    ? rows.map((pr) => `<li class="admin-row">
      <div class="admin-row-main">
        <strong>${escapeHtml(pr.title)}</strong>
        <span class="mono">${escapeHtml(pr.slug)}</span>
        <span class="muted">order ${pr.sort_order} · ${pr.visible ? "visible" : "hidden"}</span>
        <span class="muted">${escapeHtml(pr.url)}</span>
      </div>
      <div class="admin-row-actions">
        <a class="btn btn-ghost" href="/admin/projects/${encodeURIComponent(pr.slug)}/edit">Edit</a>
        <form method="post" action="/admin/projects/${encodeURIComponent(pr.slug)}/delete" class="inline-form js-confirm" data-confirm="Delete project \"${escapeHtml(pr.title)}\"? This cannot be undone."><button class="btn btn-ghost" type="submit">Delete</button></form>
      </div>
    </li>`).join("")
    : `<li class="muted">No projects yet — add the first one.</li>`;
  return adminShell("skyjrat — projects", `<div class="section-head">
      <h1 class="section-title">Projects</h1>
      <a class="btn btn-primary" href="/admin/projects/new">New project</a>
    </div>
    <ul class="admin-list">${items}</ul>
    <p><a href="/admin">← admin hub</a></p>
    ${rows.length ? `<script nonce="${nonce}">document.querySelectorAll("form.js-confirm").forEach(function (f) { f.addEventListener("submit", function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); }); });</script>` : ""}`, nonce, "/admin/projects", env);
}

function projectFormPage({ mode, fields, errors }, nonce, env) {
  const errHtml = errors?.length ? `<ul class="form-errors" role="alert">${errors.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>` : "";
  const input = (name, value, attrs = "") => `<input type="text" id="project-${name}" name="${name}" value="${escapeHtml(value ?? "")}" ${attrs} />`;
  const f = (label, control, hint, controlId) => `<div class="field"><label${controlId ? ` for="${controlId}"` : ""}>${label}</label>${control}${hint ? `<p class="field-hint">${hint}</p>` : ""}</div>`;
  return adminShell(
    `skyjrat — ${mode === "new" ? "new project" : "edit project"}`,
    `<h1 class="section-title">${mode === "new" ? "New project" : "Edit project"}</h1>
    ${errHtml}
    <form class="admin-form" method="post" action="${mode === "new" ? "/admin/projects" : "/admin/projects/" + encodeURIComponent(fields.slug)}">
      ${f("Title", input("title", fields.title, "required"), "", "project-title")}
      ${f("Slug", mode === "new" ? input("slug", fields.slug) : `<input type="text" id="project-slug" value="${escapeHtml(fields.slug)}" disabled />`, mode === "new" ? "Lowercase, hyphens or underscores. Leave blank to derive it from the title." : "Slugs are permanent once created.", "project-slug")}
      ${f("Blurb", `<textarea name="blurb" id="project-blurb" rows="4" required>${escapeHtml(fields.blurb ?? "")}</textarea>`, "", "project-blurb")}
      ${f("Tags", input("tags", fields.tags), "Comma-separated, e.g. Cloudflare Workers, D1", "project-tags")}
      ${f("URL", input("url", fields.url, "required"), "Full http:// or https:// address", "project-url")}
      ${f("Sort order", input("sort_order", fields.sort_order ?? "0"), "Lower sorts first", "project-sort_order")}
      <label class="check-row"><input type="checkbox" name="visible" ${fields.visible ? "checked" : ""} /> Visible on the public site</label>
      <div class="form-actions">
        <button class="btn btn-primary" type="submit">${mode === "new" ? "Create project" : "Save changes"}</button>
        <a class="btn btn-ghost" href="/admin/projects">Cancel</a>
      </div>
    </form>`,
    nonce,
    "/admin/projects"
  );
}

async function readProjectForm(req) {
  try {
    const fd = await req.formData();
    const data = {};
    for (const key of ["title", "slug", "blurb", "tags", "url", "sort_order", "visible"]) data[key] = fd.get(key) ?? "";
    return data;
  } catch {
    return null;
  }
}

const redirectToProjects = (req) => new Response(null, { status: 303, headers: { location: new URL("/admin/projects", req.url).href } });

async function handleProjects(req, url, env, nonce) {
  const p = url.pathname;
  const slugMatch = p.match(/^\/admin\/projects\/([A-Za-z0-9][A-Za-z0-9_-]*)\/(edit|delete)$/);
  const editMatch = p.match(/^\/admin\/projects\/([A-Za-z0-9][A-Za-z0-9_-]*)\/edit$/);
  if (p === "/admin/projects" && req.method === "GET") {
    return projectsListPage(await listProjects(env), nonce, env);
  }
  if (p === "/admin/projects/new" && req.method === "GET") {
    return projectFormPage({ mode: "new", fields: { title: "", slug: "", blurb: "", tags: "", url: "", sort_order: "0", visible: true } }, nonce, env);
  }
  if (p === "/admin/projects" && req.method === "POST") {
    const data = await readProjectForm(req);
    if (!data) return new Response("Bad request", { status: 400 });
    const checked = validateProject(data, { isNew: true });
    if (!checked.ok) return projectFormPage({ mode: "new", fields: checked.fields, errors: checked.errors }, nonce, env);
    if (await getProject(env, checked.value.slug)) {
      return projectFormPage({ mode: "new", fields: checked.fields, errors: [`A project with slug "${checked.value.slug}" already exists.`] }, nonce, env);
    }
    const now = Date.now();
    try {
      await env.DB.prepare("INSERT INTO projects (slug, title, blurb, tags, url, sort_order, visible, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(checked.value.slug, checked.value.title, checked.value.blurb, checked.value.tags, checked.value.url, checked.value.sort_order, checked.value.visible ? 1 : 0, now).run();
    } catch {
      return projectFormPage({ mode: "new", fields: checked.fields, errors: [`Could not create project "${checked.value.slug}" — it may already exist.`] }, nonce, env);
    }
    homeCache = null;
    return redirectToProjects(req);
  }
  if (editMatch && req.method === "GET") {
    const project = await getProject(env, editMatch[1]);
    if (!project) return new Response("Not found", { status: 404 });
    return projectFormPage({ mode: "edit", fields: { title: project.title, slug: project.slug, blurb: project.blurb, tags: project.tags, url: project.url, sort_order: String(project.sort_order), visible: !!project.visible } }, nonce, env);
  }
  if (slugMatch && req.method === "POST" && slugMatch[2] === "delete") {
    await env.DB.prepare("DELETE FROM projects WHERE slug = ?").bind(slugMatch[1]).run();
    homeCache = null;
    return redirectToProjects(req);
  }
  if (p.match(/^\/admin\/projects\/([A-Za-z0-9][A-Za-z0-9_-]*)$/) && req.method === "POST") {
    const slug = p.match(/^\/admin\/projects\/([A-Za-z0-9][A-Za-z0-9_-]*)$/)[1];
    const existing = await getProject(env, slug);
    if (!existing) return new Response("Not found", { status: 404 });
    const data = await readProjectForm(req);
    if (!data) return new Response("Bad request", { status: 400 });
    const checked = validateProject({ ...data, slug }, { isNew: false });
    if (!checked.ok) return projectFormPage({ mode: "edit", fields: { ...checked.fields, slug }, errors: checked.errors }, nonce, env);
    await env.DB.prepare("UPDATE projects SET title = ?, blurb = ?, tags = ?, url = ?, sort_order = ?, visible = ?, updated_at = ? WHERE slug = ?")
      .bind(checked.value.title, checked.value.blurb, checked.value.tags, checked.value.url, checked.value.sort_order, checked.value.visible ? 1 : 0, Date.now(), slug).run();
    homeCache = null;
    return redirectToProjects(req);
  }
  return new Response("Not found", { status: 404 });
}

// ---------------------------------------------------------------------------
// Images (R2) — uploads from the post editor, served by the Worker at
// /images/<key>. Keys are random and unique, so responses are immutable-
// cached forever. SVG is deliberately not accepted: it can carry script
// and would be served inline. Deleting a post does not delete its images
// (orphans are harmless and cheap; prune them from the dashboard if
// you ever care).
// ---------------------------------------------------------------------------

const IMAGE_TYPES = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/webp": "webp",
  "image/gif": "gif",
};
const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MiB
const IMAGE_KEY_RE = /^[A-Za-z0-9_-]{16,64}\.(jpg|png|webp|gif)$/;

function validateImageUpload(file) {
  if (!file || typeof file.type !== "string" || typeof file.size !== "number") {
    return { ok: false, error: "no image file was uploaded", status: 400 };
  }
  if (!IMAGE_TYPES[file.type]) {
    return { ok: false, error: "unsupported image type — use JPEG, PNG, WebP, or GIF", status: 415 };
  }
  if (file.size === 0) return { ok: false, error: "the file is empty", status: 400 };
  if (file.size > MAX_IMAGE_BYTES) {
    return { ok: false, error: "image is too large — the limit is 5 MB", status: 413 };
  }
  return { ok: true, ext: IMAGE_TYPES[file.type], type: file.type };
}

function imageKey(ext) {
  return base64url(crypto.getRandomValues(new Uint8Array(18))) + "." + ext;
}

// The declared MIME type alone is not proof of content: check the
// file's magic bytes against the declared type before storing it
// under that type's content-type. Signature families only — full
// parsing stays best-effort in parseImageDimensions.
function imageMagicMatches(bytes, type) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const sig = (offset, codes) => codes.every((c, i) => b[offset + i] === c);
  const ascii = (offset, s) => [...s].every((ch, i) => b[offset + i] === ch.charCodeAt(0));
  switch (type) {
    case "image/png":
      return sig(0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    case "image/gif":
      return ascii(0, "GIF87a") || ascii(0, "GIF89a");
    case "image/jpeg":
      return sig(0, [0xff, 0xd8, 0xff]);
    case "image/webp":
      return b.length >= 12 && ascii(0, "RIFF") && ascii(8, "WEBP");
    default:
      return false;
  }
}

// Intrinsic dimensions read straight from an image's header bytes, so
// rendered <img> tags can carry width/height and reserve layout space
// (no CLS while images load). Dependency-free and bounded: it only ever
// inspects the first few hundred bytes of the formats uploads accept.
// Returns { width, height } or null when the header is unrecognised —
// callers then render without dimensions, as before.
function parseImageDimensions(bytes, type) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const u16be = (o) => (b[o] << 8) | b[o + 1];
  const u16le = (o) => b[o] | (b[o + 1] << 8);
  const u24le = (o) => b[o] | (b[o + 1] << 8) | (b[o + 2] << 16);
  const ok = (w, h) => (Number.isInteger(w) && Number.isInteger(h) && w > 0 && h > 0 ? { width: w, height: h } : null);
  try {
    if (type === "image/png" && b.length >= 24) {
      // PNG signature + IHDR: width and height are big-endian at 16/20.
      if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return ok(u16be(16) << 16 | u16be(18), u16be(20) << 16 | u16be(22));
      return null;
    }
    if (type === "image/gif" && b.length >= 10 && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) {
      return ok(u16le(6), u16le(8)); // little-endian logical screen size
    }
    if (type === "image/webp" && b.length >= 21 && b[0] === 0x52 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) {
      const chunk = String.fromCharCode(b[12], b[13], b[14], b[15]);
      if (chunk === "VP8X" && b.length >= 30) return ok(u24le(24) + 1, u24le(27) + 1); // extended header stores dims minus one
      if (chunk === "VP8 " && b.length >= 30) {
        // Lossy bitstream: 14-bit dims at 26/28, masked off the scale bits.
        if (b[23] === 0x9d && b[24] === 0x01 && b[25] === 0x2a) return ok(u16le(26) & 0x3fff, u16le(28) & 0x3fff);
        return null;
      }
      if (chunk === "VP8L" && b.length >= 25 && b[20] === 0x2f) {
        // Lossless: 14-bit width-1 and height-1 packed into a LE uint32 at 21.
        const v = b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24);
        return ok((v & 0x3fff) + 1, ((v >> 14) & 0x3fff) + 1);
      }
      return null;
    }
    if (type === "image/jpeg" && b.length >= 4 && b[0] === 0xff && b[1] === 0xd8) {
      // Walk segments until a Start-Of-Frame marker carries the dims.
      const SOF = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
      let i = 2;
      while (i + 4 <= b.length) {
        if (b[i] !== 0xff) return null;
        const marker = b[i + 1];
        if (marker === 0xda || marker === 0xd9) return null; // start of scan / end of image, no SOF seen
        if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) { i += 2; continue; } // standalone markers, no length field
        const len = u16be(i + 2);
        if (len < 2 || i + 2 + len > b.length) return null;
        if (SOF.has(marker)) {
          if (len < 7) return null;
          return ok(u16be(i + 7), u16be(i + 5)); // height first, then width
        }
        i += 2 + len;
      }
      return null;
    }
    return null;
  } catch {
    return null;
  }
}

// Resolve intrinsic sizes for every /images/ reference in a post body
// from the R2 customMetadata recorded at upload, so public and preview
// renders can emit width/height. Missing binding, missing objects, or
// uploads from before dimensions were recorded simply yield no entry —
// the image still renders, just without reserved space.
async function imageDimensionsForBody(env, body) {
  const dims = new Map();
  if (!env.IMAGES) return dims;
  const keys = [...new Set([...String(body ?? "").matchAll(/\/(images\/[A-Za-z0-9_-]+\.(?:jpg|png|webp|gif))/g).map((m) => m[1])])].slice(0, 20);
  await Promise.all(keys.map(async (key) => {
    try {
      const meta = await env.IMAGES.head(key.slice("images/".length));
      const w = Number(meta?.customMetadata?.width);
      const h = Number(meta?.customMetadata?.height);
      if (Number.isInteger(w) && Number.isInteger(h) && w > 0 && h > 0) dims.set("/" + key, { width: w, height: h });
    } catch {
      // A failed head must not fail the page render.
    }
  }));
  return dims;
}

async function handleImageUpload(req, env) {
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405, headers: { allow: "POST" } });
  if (!env.IMAGES) return json({ error: "image uploads are unavailable" }, 503);
  let form;
  try {
    form = await req.formData();
  } catch {
    return json({ error: "invalid upload" }, 400);
  }
  const checked = validateImageUpload(form.get("image"));
  if (!checked.ok) return json({ error: checked.error }, checked.status);
  const file = form.get("image");
  const key = imageKey(checked.ext);
  let bytes;
  try {
    bytes = await file.arrayBuffer();
  } catch {
    return json({ error: "could not read the uploaded file" }, 400);
  }
  if (!imageMagicMatches(bytes, checked.type)) {
    return json({ error: "file contents do not match its declared image type" }, 415);
  }
  const dims = parseImageDimensions(bytes, checked.type);
  try {
    await env.IMAGES.put(key, bytes, {
      httpMetadata: { contentType: checked.type },
      // Recorded so renders can emit width/height (no CLS); omitted when
      // the header could not be parsed — the image still serves fine.
      ...(dims ? { customMetadata: { width: String(dims.width), height: String(dims.height) } } : {}),
    });
  } catch (err) {
    console.error("image upload failed:", err);
    return json({ error: "image storage is unavailable — please try again later" }, 502);
  }
  return json({ url: "/images/" + key, ...(dims ? { width: dims.width, height: dims.height } : {}) });
}

async function handleImage(req, env) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  }
  let key;
  try {
    key = decodeURIComponent(new URL(req.url).pathname.slice("/images/".length));
  } catch {
    return new Response("Not found", { status: 404 }); // malformed %-escapes
  }
  if (!IMAGE_KEY_RE.test(key)) return new Response("Not found", { status: 404 });
  if (!env.IMAGES) return new Response("temporarily unavailable", { status: 503 });
  let object;
  try {
    object = await env.IMAGES.get(key);
  } catch (err) {
    console.error("image read failed:", err);
    return new Response("image storage is unavailable", { status: 502 });
  }
  if (!object) return new Response("Not found", { status: 404 });
  const headers = {
    "content-type": object.httpMetadata?.contentType || "application/octet-stream",
    "cache-control": "public, max-age=31536000, immutable",
    "x-content-type-options": "nosniff",
  };
  return new Response(req.method === "HEAD" ? null : object.body, { headers });
}

// First /images/ Markdown image in a post body, as an absolute URL — used
// as the post's og:image (falls back to the site-wide og-image.png).
function firstPostImage(body) {
  const m = String(body ?? "").match(/!\[[^\]]*\]\((\/images\/[A-Za-z0-9_-]+\.(?:jpg|png|webp|gif))\)/);
  return m ? "https://skyjrat.com" + m[1] : null;
}

// ---------------------------------------------------------------------------
// Posts admin (Phase 3) — CRUD behind the existing session gate in
// handleAdmin(), mirroring handleProjects(). Bodies are Markdown, stored
// as text and rendered by renderMarkdown(). A post's slug can be changed
// while it is a draft, but locks permanently once published, so live
// URLs never break.
// ---------------------------------------------------------------------------

function validatePost(data, { isNew = true } = {}) {
  const fields = {
    title: String(data.title ?? "").trim(),
    slug: String(data.slug ?? "").trim().toLowerCase(),
    date: String(data.date ?? "").trim(),
    excerpt: String(data.excerpt ?? "").trim(),
    tags: String(data.tags ?? "").trim(),
    body: String(data.body ?? ""),
    status: String(data.status ?? "").toLowerCase() === "published" ? "published" : "draft",
  };
  const errors = [];
  if (!fields.title) errors.push("Title is required.");
  else if (fields.title.length > 120) errors.push("Title must be 120 characters or fewer.");
  if (isNew && !fields.slug) fields.slug = slugify(fields.title);
  if (!SLUG_RE.test(fields.slug)) {
    errors.push("Slug must start with a letter or number and contain only lowercase letters, numbers, hyphens, or underscores (max 64 characters).");
  }
  const dm = /^(\d{4})-(\d{2})-(\d{2})$/.exec(fields.date);
  let dateOk = false;
  if (dm) {
    const d = new Date(Date.UTC(Number(dm[1]), Number(dm[2]) - 1, Number(dm[3])));
    dateOk = d.getUTCFullYear() === Number(dm[1]) && d.getUTCMonth() === Number(dm[2]) - 1 && d.getUTCDate() === Number(dm[3]);
  }
  if (!dateOk) errors.push("Date must be a real calendar date in YYYY-MM-DD form.");
  if (fields.excerpt.length > 300) errors.push("Excerpt must be 300 characters or fewer.");
  const tags = fields.tags.split(",").map((t) => t.trim()).filter(Boolean);
  if (fields.tags.length > 200) errors.push("Tags must be 200 characters or fewer.");
  if (tags.some((t) => t.length > 40)) errors.push("Each tag must be 40 characters or fewer.");
  if (!fields.body.trim()) errors.push("Body is required.");
  else if (fields.body.length > 50000) errors.push("Body must be 50,000 characters or fewer.");
  if (errors.length) return { ok: false, errors, fields };
  return { ok: true, fields, value: { ...fields, tags: tags.join(", ") } };
}

async function listPostsAdmin(env) {
  const res = await env.DB.prepare(
    "SELECT slug, title, excerpt, date, status, created_at, updated_at, tags FROM posts ORDER BY date DESC, slug ASC"
  ).all();
  return res.results || [];
}

async function getPostAdmin(env, slug) {
  return env.DB.prepare(
    "SELECT slug, title, excerpt, date, body, status, created_at, updated_at, tags FROM posts WHERE slug = ?"
  ).bind(slug).first();
}

function postsListPage(rows, nonce, env) {
  const items = rows.length
    ? rows.map((po) => `<li class="admin-row">
      <div class="admin-row-main">
        <strong>${escapeHtml(po.title)}</strong>
        <span class="mono">/posts/${escapeHtml(po.slug)}</span>
        <span class="muted">${escapeHtml(po.date)}</span>
        <span class="status-badge status-${po.status}">${po.status}</span>
      </div>
      <div class="admin-row-actions">
        <a class="btn btn-ghost" href="/admin/posts/${encodeURIComponent(po.slug)}/preview">Preview</a>
        <a class="btn btn-ghost" href="/admin/posts/${encodeURIComponent(po.slug)}/edit">Edit</a>
        <form method="post" action="/admin/posts/${encodeURIComponent(po.slug)}/delete" class="inline-form js-confirm" data-confirm="Delete post \"${escapeHtml(po.title)}\"? This cannot be undone."><button class="btn btn-ghost" type="submit">Delete</button></form>
      </div>
    </li>`).join("")
    : `<li class="muted">No posts yet — write the first one.</li>`;
  return adminShell("skyjrat — writing", `<div class="section-head">
      <h1 class="section-title">Writing</h1>
      <a class="btn btn-primary" href="/admin/posts/new">New post</a>
    </div>
    <ul class="admin-list">${items}</ul>
    <p><a href="/admin">← admin hub</a></p>
    ${rows.length ? `<script nonce="${nonce}">document.querySelectorAll("form.js-confirm").forEach(function (f) { f.addEventListener("submit", function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); }); });</script>` : ""}`, nonce, "/admin/posts", env);
}

function postFormPage({ mode, fields, errors, slugLocked }, nonce, env) {
  const errHtml = errors?.length ? `<ul class="form-errors" role="alert">${errors.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>` : "";
  const f = (label, control, hint, controlId) => `<div class="field"><label${controlId ? ` for="${controlId}"` : ""}>${label}</label>${control}${hint ? `<p class="field-hint">${hint}</p>` : ""}</div>`;
  return adminShell(
    `skyjrat — ${mode === "new" ? "new post" : "edit post"}`,
    `<h1 class="section-title">${mode === "new" ? "New post" : "Edit post"}</h1>
    ${errHtml}
    <p class="draft-restore-notice" id="draft-restore" hidden>Restored unsaved changes from <span id="draft-restore-time"></span>. <button type="button" id="draft-discard">Discard</button></p>
    <div class="editor-layout">
    <form class="admin-form" id="post-form" data-draft-key="${mode === "new" ? "skyjrat:draft:new" : "skyjrat:draft:" + encodeURIComponent(fields.slug)}" method="post" action="${mode === "new" ? "/admin/posts" : "/admin/posts/" + encodeURIComponent(fields.slug)}">
      ${f("Title", `<input type="text" id="post-title" name="title" value="${escapeHtml(fields.title ?? "")}" required />`, "", "post-title")}
      ${f("Slug", slugLocked ? `<input type="text" id="post-slug" value="${escapeHtml(fields.slug)}" disabled />` : `<input type="text" id="post-slug" name="slug" value="${escapeHtml(fields.slug ?? "")}" />`, slugLocked ? "Published slugs are permanent — this URL never changes." : "Leave blank to derive it from the title. Changeable while this post is a draft.", "post-slug")}
      ${f("Date", `<input type="date" id="post-date" name="date" value="${escapeHtml(fields.date ?? "")}" required />`, "", "post-date")}
      ${f("Excerpt", `<textarea name="excerpt" id="post-excerpt" rows="2">${escapeHtml(fields.excerpt ?? "")}</textarea>`, "Shown in the Writing list and the RSS feed. Leave blank to fall back to the title.", "post-excerpt")}
      ${f("Tags", `<input type="text" id="post-tags" name="tags" value="${escapeHtml(fields.tags ?? "")}" />`, "Comma-separated, e.g. meta, cloudflare. Used for the Writing filter and search-engine keywords.", "post-tags")}
      ${f("Body (Markdown)", `<textarea name="body" id="post-body" rows="16" class="mono" required>${escapeHtml(fields.body ?? "")}</textarea>`, "Markdown: # headings, **bold**, `code`, fenced code blocks, lists, blockquotes, tables, links. Raw HTML is escaped, not rendered.", "post-body")}
      <div class="field image-upload">
        <label for="image-file">Insert image</label>
        <div class="image-upload-row">
          <input type="file" id="image-file" accept="image/jpeg,image/png,image/webp,image/gif" />
          <input type="text" id="image-alt" aria-label="Alt text (describe the image)" placeholder="Alt text (describe the image)" />
          <button class="btn btn-ghost" type="button" id="image-upload-btn">Upload &amp; insert</button>
        </div>
        <p class="field-hint">JPEG, PNG, WebP or GIF, up to 5 MB. Uploaded images are stored in R2 and inserted into the body above at the cursor.</p>
        <p class="image-upload-status" id="image-upload-status" role="status" aria-live="polite"></p>
      </div>
      <div class="field"><label>Status</label>
        <label class="check-row"><input type="radio" name="status" value="draft" ${fields.status !== "published" ? "checked" : ""} /> Draft — only visible here</label>
        <label class="check-row"><input type="radio" name="status" value="published" ${fields.status === "published" ? "checked" : ""} /> Published — live on the site</label>
      </div>
      <div class="form-actions">
        <button class="btn btn-primary" type="submit">${mode === "new" ? "Create post" : "Save changes"}</button>
        <a class="btn btn-ghost" href="/admin/posts">Cancel</a>
      </div>
    </form>
    <aside class="preview-box" aria-label="Live preview">
      <p class="preview-head">Live preview</p>
      <div class="preview-body prose" id="live-preview"></div>
    </aside>
    </div>
    <script type="module" nonce="${nonce}">
      import { renderMarkdown } from "/js/markdown.js";
      var escapeHtml = function (s) {
        return String(s).replace(/[&<>\"']/g, function (c) {
          return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
        });
      };
      var titleEl = document.getElementById("post-title");
      var dateEl = document.getElementById("post-date");
      var bodyEl = document.getElementById("post-body");
      var out = document.getElementById("live-preview");
      function formatPreviewDate(iso) {
        var m = /^(\\d{4})-(\\d{2})-(\\d{2})$/.exec(iso || "");
        if (!m) return iso || "";
        var months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        var month = Number(m[2]);
        var day = Number(m[3]);
        return month >= 1 && month <= 12 && day >= 1 && day <= 31 ? day + " " + months[month - 1] + " " + m[1] : iso;
      }
      // Intrinsic sizes returned by uploads this session, so the live
      // preview reserves the same space the public page will. Images
      // already saved before an edit resolve their sizes on the server.
      var uploadedDims = {};
      function renderLivePreview() {
        var words = bodyEl.value.replace(/\`\`\`[\\s\\S]*?(\`\`\`|$)/g, " ").split(/\\s+/).filter(Boolean).length;
        out.innerHTML =
          "<h1>" + escapeHtml(titleEl.value.trim() || "Untitled") + "</h1>" +
          "<p class=\\"post-date\\">" + escapeHtml(formatPreviewDate(dateEl.value)) + " · " + Math.max(1, Math.ceil(words / 200)) + " min read</p>" +
          renderMarkdown(bodyEl.value, new Map(Object.entries(uploadedDims)));
      }
      [titleEl, dateEl, bodyEl].forEach(function (el) { el.addEventListener("input", renderLivePreview); });
      renderLivePreview();

      // Image upload: POST to /admin/images, then insert ![alt](url) at
      // the textarea cursor and re-render the live preview.
      var fileEl = document.getElementById("image-file");
      var altEl = document.getElementById("image-alt");
      var uploadBtn = document.getElementById("image-upload-btn");
      var uploadStatus = document.getElementById("image-upload-status");
      uploadBtn.addEventListener("click", function () {
        var file = fileEl.files && fileEl.files[0];
        if (!file) { uploadStatus.textContent = "Choose an image first."; return; }
        uploadBtn.disabled = true;
        uploadStatus.textContent = "Uploading…";
        var fd = new FormData();
        fd.append("image", file);
        fetch("/admin/images", { method: "POST", body: fd })
          .then(function (r) {
            return r.json().catch(function () { return {}; }).then(function (d) {
              if (!r.ok) throw new Error(d.error || "upload failed");
              if (d.width && d.height) uploadedDims[d.url] = { width: d.width, height: d.height };
              return d.url;
            });
          })
          .then(function (url) {
            // Alt text goes inside ![...](...): strip the characters that
            // could break out of the brackets and inject more Markdown.
            var alt = (altEl.value.trim() || file.name.replace(/\.[^.]+$/, ""))
              .replace(/[\[\]()\\]/g, "")
              .replace(/\s+/g, " ")
              .trim();
            var snippet = "![" + alt + "](" + url + ")";
            var start = bodyEl.selectionStart ?? bodyEl.value.length;
            var end = bodyEl.selectionEnd ?? bodyEl.value.length;
            bodyEl.value = bodyEl.value.slice(0, start) + "\\n" + snippet + "\\n" + bodyEl.value.slice(end);
            bodyEl.focus();
            bodyEl.setSelectionRange(start + snippet.length + 2, start + snippet.length + 2);
            fileEl.value = "";
            altEl.value = "";
            uploadStatus.textContent = "Inserted into the body — see the live preview.";
            renderLivePreview();
          })
          .catch(function (err) { uploadStatus.textContent = err.message; })
          .finally(function () { uploadBtn.disabled = false; });
      });

      // Draft autosave: persist field values to localStorage on input
      // (debounced) so a lost tab doesn't lose writing. On load, restore
      // only when the saved draft differs from the server-rendered form;
      // submitting clears it (a validation re-render carries the values).
      var formEl = document.getElementById("post-form");
      var draftKey = formEl.dataset.draftKey;
      var slugEl = document.getElementById("post-slug");
      var excerptEl = document.getElementById("post-excerpt");
      var tagsEl = document.getElementById("post-tags");
      function collectDraft() {
        var checked = formEl.querySelector('input[name="status"]:checked');
        return {
          title: titleEl.value,
          slug: slugEl ? slugEl.value : "",
          date: dateEl.value,
          excerpt: excerptEl.value,
          tags: tagsEl.value,
          body: bodyEl.value,
          status: checked ? checked.value : "draft",
        };
      }
      var draftTimer = null;
      function scheduleDraftSave() {
        clearTimeout(draftTimer);
        draftTimer = setTimeout(function () {
          try { localStorage.setItem(draftKey, JSON.stringify({ at: Date.now(), fields: collectDraft() })); } catch (e) {}
        }, 400);
      }
      [titleEl, dateEl, excerptEl, tagsEl, bodyEl].concat(slugEl ? [slugEl] : []).forEach(function (el) {
        el.addEventListener("input", scheduleDraftSave);
      });
      formEl.querySelectorAll('input[name="status"]').forEach(function (el) {
        el.addEventListener("change", scheduleDraftSave);
      });
      try {
        var saved = JSON.parse(localStorage.getItem(draftKey) || "null");
        if (saved && saved.fields && JSON.stringify(saved.fields) !== JSON.stringify(collectDraft())) {
          titleEl.value = saved.fields.title || "";
          if (slugEl) slugEl.value = saved.fields.slug || "";
          dateEl.value = saved.fields.date || "";
          excerptEl.value = saved.fields.excerpt || "";
          tagsEl.value = saved.fields.tags || "";
          bodyEl.value = saved.fields.body || "";
          formEl.querySelectorAll('input[name="status"]').forEach(function (el) {
            el.checked = el.value === (saved.fields.status || "draft");
          });
          document.getElementById("draft-restore-time").textContent =
            saved.at ? new Date(saved.at).toLocaleTimeString() : "";
          document.getElementById("draft-restore").hidden = false;
          renderLivePreview();
        }
      } catch (e) {}
      document.getElementById("draft-discard").addEventListener("click", function () {
        try { localStorage.removeItem(draftKey); } catch (e) {}
        location.reload();
      });
      formEl.addEventListener("submit", function () {
        try { localStorage.removeItem(draftKey); } catch (e) {}
      });
    </script>`,
    nonce,
    "/admin/posts"
  );
}

async function readPostForm(req) {
  try {
    const fd = await req.formData();
    const data = {};
    for (const key of ["title", "slug", "date", "excerpt", "tags", "body", "status", "action"]) data[key] = fd.get(key) ?? "";
    return data;
  } catch {
    return null;
  }
}

// Preview a post exactly as postPage renders it, behind the session
// gate, with a banner and noindex so drafts never leak into search.
// Works for saved posts (GET .../preview) and for unsaved form input
// (POST with action=preview), without writing anything to D1.
async function previewPostPage(post, nonce, note, backHref, backLabel, env) {
  // Strip the analytics pixel: postPage() includes it for public pages,
  // but a preview is an admin view — recording it would pollute the
  // /404 bucket (normalizeTrackPath collapses /admin/... to /404).
  const dims = await imageDimensionsForBody(env, post.body);
  const page = postPage(post, null, null, nonce, renderMarkdown(post.body, dims), readingMinutes(post.body), firstPostImage(post.body), env)
    .replace(TRACK_SCRIPT(nonce), "");
  const withMeta = page.replace("</head>", '  <meta name="robots" content="noindex, nofollow" />\n</head>');
  const withBanner = withMeta.replace("<body>", `<body>\n  <div class="preview-banner" role="status">${escapeHtml(note)} <a class="preview-back" href="${escapeHtml(backHref)}">${escapeHtml(backLabel)}</a></div>`);
  return new Response(injectNonce(withBanner, nonce), { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
}

const redirectToPosts = (req) => new Response(null, { status: 303, headers: { location: new URL("/admin/posts", req.url).href } });

async function handlePosts(req, url, env, nonce) {
  const p = url.pathname;
  const slugRe = /^\/admin\/posts\/([A-Za-z0-9][A-Za-z0-9_-]*)$/;
  const editMatch = p.match(/^\/admin\/posts\/([A-Za-z0-9][A-Za-z0-9_-]*)\/edit$/);
  const deleteMatch = p.match(/^\/admin\/posts\/([A-Za-z0-9][A-Za-z0-9_-]*)\/delete$/);
  const previewMatch = p.match(/^\/admin\/posts\/([A-Za-z0-9][A-Za-z0-9_-]*)\/preview$/);
  if (p === "/admin/posts" && req.method === "GET") {
    return postsListPage(await listPostsAdmin(env), nonce, env);
  }
  if (p === "/admin/posts/new" && req.method === "GET") {
    return postFormPage({ mode: "new", slugLocked: false, fields: { title: "", slug: "", date: new Date().toISOString().slice(0, 10), excerpt: "", tags: "", body: "", status: "draft" } }, nonce, env);
  }
  if (p === "/admin/posts" && req.method === "POST") {
    const data = await readPostForm(req);
    if (!data) return new Response("Bad request", { status: 400 });
    const checked = validatePost(data, { isNew: true });
    if (!checked.ok) return postFormPage({ mode: "new", slugLocked: false, fields: checked.fields, errors: checked.errors }, nonce, env);
    if (data.action === "preview") return await previewPostPage(checked.value, nonce, "Unsaved preview — nothing has been saved yet.", "/admin/posts/new", "← Back to the form", env);
    if (await getPostAdmin(env, checked.value.slug)) {
      return postFormPage({ mode: "new", slugLocked: false, fields: checked.fields, errors: [`A post with slug "${checked.value.slug}" already exists.`] }, nonce, env);
    }
    const now = Date.now();
    try {
      await env.DB.prepare("INSERT INTO posts (slug, title, excerpt, date, body, status, created_at, updated_at, tags) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(checked.value.slug, checked.value.title, checked.value.excerpt, checked.value.date, checked.value.body, checked.value.status, now, now, checked.value.tags).run();
    } catch {
      return postFormPage({ mode: "new", slugLocked: false, fields: checked.fields, errors: [`Could not create post "${checked.value.slug}" — it may already exist.`] }, nonce, env);
    }
    homeCache = null;
    return redirectToPosts(req);
  }
  if (editMatch && req.method === "GET") {
    const post = await getPostAdmin(env, editMatch[1]);
    if (!post) return new Response("Not found", { status: 404 });
    return postFormPage({ mode: "edit", slugLocked: post.status === "published", fields: { title: post.title, slug: post.slug, date: post.date, excerpt: post.excerpt, tags: post.tags || "", body: post.body, status: post.status } }, nonce, env);
  }
  if (previewMatch && req.method === "GET") {
    const post = await getPostAdmin(env, previewMatch[1]);
    if (!post) return new Response("Not found", { status: 404 });
    return await previewPostPage(post, nonce, post.status === "published" ? "Preview of a published post — the public URL shows the same page." : "Draft preview — this post is not visible on the public site yet.", `/admin/posts/${encodeURIComponent(post.slug)}/edit`, "← Back to edit", env);
  }
  if (deleteMatch && req.method === "POST") {
    await env.DB.prepare("DELETE FROM posts WHERE slug = ?").bind(deleteMatch[1]).run();
    homeCache = null;
    postCache.delete(deleteMatch[1]);
    return redirectToPosts(req);
  }
  if (slugRe.test(p) && req.method === "POST") {
    const slug = slugRe.exec(p)[1];
    const existing = await getPostAdmin(env, slug);
    if (!existing) return new Response("Not found", { status: 404 });
    const data = await readPostForm(req);
    if (!data) return new Response("Bad request", { status: 400 });
    const locked = existing.status === "published";
    const checked = validatePost({ ...data, slug: locked ? existing.slug : data.slug }, { isNew: false });
    if (!checked.ok) {
      return postFormPage({ mode: "edit", slugLocked: locked, fields: { ...checked.fields, slug: locked ? existing.slug : checked.fields.slug }, errors: checked.errors }, nonce, env);
    }
    if (data.action === "preview") return await previewPostPage({ ...checked.value, slug: locked ? existing.slug : checked.value.slug }, nonce, "Unsaved preview — nothing has been saved yet.", `/admin/posts/${encodeURIComponent(slug)}/edit`, "← Back to edit", env);
    if (!locked && checked.value.slug !== slug && (await getPostAdmin(env, checked.value.slug))) {
      return postFormPage({ mode: "edit", slugLocked: false, fields: checked.fields, errors: [`A post with slug "${checked.value.slug}" already exists.`] }, nonce, env);
    }
    try {
      await env.DB.prepare("UPDATE posts SET slug = ?, title = ?, excerpt = ?, date = ?, body = ?, status = ?, updated_at = ?, tags = ? WHERE slug = ?")
        .bind(checked.value.slug, checked.value.title, checked.value.excerpt, checked.value.date, checked.value.body, checked.value.status, Date.now(), checked.value.tags, slug).run();
    } catch (err) {
      // PK race: the pre-check above passed, but another request took
      // this slug first. Re-render with the same error instead of a 500.
      // A locked (published) slug cannot collide, so anything else is
      // a genuine failure — let it surface.
      if (locked) throw err;
      return postFormPage({ mode: "edit", slugLocked: false, fields: checked.fields, errors: [`A post with slug "${checked.value.slug}" already exists.`] }, nonce, env);
    }
    homeCache = null;
    postCache.delete(slug);
    postCache.delete(checked.value.slug);
    return redirectToPosts(req);
  }
  return new Response("Not found", { status: 404 });
}

// ---------------------------------------------------------------------------
// Public content rendering
// ---------------------------------------------------------------------------

function stampedResponse(htmlText, nonce, env) {
  return new Response(versionAssetUrls(injectNonce(injectStaticSnippets(htmlText, nonce), nonce), assetVersion(env)), {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

async function fetchStaticShell(env, pathname) {
  const res = await env.ASSETS.fetch(new Request(new URL(pathname, "https://skyjrat.com"), { method: "GET" }));
  if (!res.ok) throw new Error(`static shell ${pathname} returned ${res.status}`);
  return res.text();
}

async function serve404(req, env, nonce) {
  if (!env.ASSETS) return new Response("internal error (assets binding missing)", { status: 500 });
  const res = await env.ASSETS.fetch(new Request(new URL("/404.html", req.url), { method: "GET" }));
  const stamped = versionAssetUrls(injectNonce(injectStaticSnippets(await res.text(), nonce), nonce), assetVersion(env));
  return new Response(stamped, {
    status: 404,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

function renderProjects(rows) {
  if (!rows.length) return '<p class="muted">Projects are being written up.</p>';
  return rows
    .map((pr) => {
      const tags = String(pr.tags || "").split(",").map((t) => t.trim()).filter(Boolean);
      const link = isSafeUrl(pr.url)
        ? `<a class="card-link" href="${escapeHtml(pr.url)}">View project <span class="arrow" aria-hidden="true">→</span></a>`
        : "";
      return (
        `<article class="card reveal"><h3>${escapeHtml(pr.title)}</h3><p>${escapeHtml(pr.blurb)}</p>` +
        (tags.length ? `<div class="tags">${tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join("")}</div>` : "") +
        link +
        `</article>`
      );
    })
    .join("");
}

function parseTags(tags) {
  return String(tags || "").split(",").map((t) => t.trim()).filter(Boolean);
}

function renderPostList(rows) {
  if (!rows.length) {
    return '<li class="post-empty">Nothing here yet — posts will appear here as I write them.</li>';
  }
  const items = rows
    .map((po) => {
      const date = `${escapeHtml(formatPostDate(po.date))} · ${readingMinutes(po.body)} min read`;
      const tags = parseTags(po.tags);
      return (
        `<li data-tags="${escapeHtml(tags.join(" ").toLowerCase())}"><a class="post reveal" href="/posts/${escapeHtml(po.slug)}">` +
        `<span class="post-date">${date}</span>` +
        `<span class="post-title">${escapeHtml(po.title)}</span>` +
        (po.excerpt ? `<span class="post-excerpt">${escapeHtml(po.excerpt)}</span>` : "") +
        (tags.length ? `<span class="post-tags">${tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join("")}</span>` : "") +
        `</a></li>`
      );
    })
    .join("");
  return items;
}

function renderTagFilter(rows) {
  const allTags = [...new Set(rows.flatMap((po) => parseTags(po.tags)))].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
  if (!allTags.length) return "";
  // Client-side filter (main.js); no-JS still shows all posts.
  return (
    `<div class="tag-filter" role="group" aria-label="Filter writing by tag">` +
    `<button type="button" class="tag-filter-btn active" data-filter="" aria-pressed="true">All</button>` +
    allTags.map((t) => `<button type="button" class="tag-filter-btn" data-filter="${escapeHtml(t.toLowerCase())}" aria-pressed="false">${escapeHtml(t)}</button>`).join("") +
    `</div>`
  );
}

async function handleHome(req, env, nonce) {
  if (req.method === "HEAD") {
    if (!env.ASSETS) return new Response(null, { status: 500 });
    if (!env.DB) return new Response(null, { status: 503 });
    return new Response(null, { status: 200 });
  }
  if (req.method !== "GET") {
    return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  }
  if (!env.ASSETS) return new Response("internal error (assets binding missing)", { status: 500 });
  if (!env.DB) return new Response("temporarily unavailable", { status: 503 });
  try {
    await ensureSchema(env.DB);
    await ensureSeed(env.DB);
    const [projectsRes, postsRes] = await Promise.all([
      env.DB.prepare("SELECT slug, title, blurb, tags, url, sort_order FROM projects WHERE visible = 1 ORDER BY sort_order ASC, slug ASC").all(),
      env.DB.prepare("SELECT slug, title, excerpt, date, body, tags FROM posts WHERE status = 'published' ORDER BY date DESC, slug ASC").all(),
    ]);
    const shell = await fetchStaticShell(env, "/");
    // Function replacers, not strings: a blurb/title/excerpt containing
    // `$&` or `$$` would otherwise be read as a replacement pattern
    // (inserting the placeholder text or dropping a `$`).
    const rendered = shell
      .replace("<!--PROJECTS-->", () => renderProjects(projectsRes.results))
      .replace("<!--TAGFILTER-->", () => renderTagFilter(postsRes.results))
      .replace("<!--POSTS-->", () => renderPostList(postsRes.results));
    homeCache = { html: rendered, at: Date.now() };
    return stampedResponse(rendered, nonce, env);
  } catch (err) {
    console.error("home render failed:", err);
    if (homeCache) return stampedResponse(homeCache.html, nonce, env); // stale beats 503
    return new Response("temporarily unavailable", { status: 503 });
  }
}

function renderPostNav(prev, next) {
  if (!prev && !next) return "";
  const link = (po, label, cls) =>
    `<a class="post-nav-link${cls ? " " + cls : ""}" href="/posts/${escapeHtml(po.slug)}">` +
    `<span class="post-nav-label">${label}</span>` +
    `<span class="post-nav-title">${escapeHtml(po.title)}</span></a>`;
  return (
    `<nav class="post-nav" aria-label="More writing">` +
    (prev ? link(prev, "← Newer", "") : "") +
    (next ? link(next, "Older →", "next") : "") +
    `</nav>`
  );
}

function postPage(post, prev, next, nonce, bodyHtml, minutes, ogImage, env) {
  const desc = post.excerpt || post.title;
  const og = ogImage || "https://skyjrat.com/og-image.png";
  const tags = parseTags(post.tags);
  const ld = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "BlogPosting",
    headline: post.title,
    description: desc,
    datePublished: post.date,
    image: og,
    url: `https://skyjrat.com/posts/${post.slug}`,
    author: { "@type": "Person", name: "skyjrat" },
    publisher: { "@type": "Organization", name: "skyjrat" },
    ...(tags.length ? { keywords: tags.join(", ") } : {}),
  }).replace(/<\//g, "<\\/");
  return versionAssetUrls(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>${escapeHtml(post.title)} — skyjrat</title>
  <meta name="description" content="${escapeHtml(desc)}" />
  <meta property="og:type" content="article" />
  <meta property="og:site_name" content="skyjrat" />
  <meta property="og:title" content="${escapeHtml(post.title)}" />
  <meta property="og:description" content="${escapeHtml(desc)}" />
  <meta property="og:url" content="https://skyjrat.com/posts/${escapeHtml(post.slug)}" />
  <meta property="og:image" content="${escapeHtml(og)}" />${og === "https://skyjrat.com/og-image.png" ? `
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta property="og:image:alt" content="skyjrat — projects &amp; writing" />` : ""}
  <link rel="canonical" href="https://skyjrat.com/posts/${escapeHtml(post.slug)}" />
  <link rel="alternate" type="application/rss+xml" title="skyjrat" href="https://skyjrat.com/feed.xml" />
  <meta name="twitter:card" content="${og === "https://skyjrat.com/og-image.png" ? "summary" : "summary_large_image"}" />
  <script type="application/ld+json">${ld}</script>
  ${FAVICON_LINK}
  <link rel="stylesheet" href="/css/styles.css" />
  ${THEME_SCRIPT(nonce)}
  <script src="/js/main.js" defer></script>
</head>
<body>
  <a class="skip-link" href="#main">Skip to content</a>
  <header class="site-header">
    <nav class="nav container" aria-label="Primary">
      <div class="nav-brand">
        <a class="nav-logo" href="/">skyjrat<span class="accent-dot">.</span></a>
        <button class="theme-toggle" id="theme-toggle" type="button" aria-label="Toggle color theme">
          <svg class="icon icon-sun" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
            <circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4 1.4-1.4"/>
          </svg>
          <svg class="icon icon-moon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>
          </svg>
        </button>
      </div>
      <div class="nav-right">
        <ul class="nav-links">
          <li><a href="/#about">About</a></li>
          <li><a href="/#projects">Projects</a></li>
          <li><a href="/#writing">Writing</a></li>
          <li><a href="/#find-me">Find me</a></li>
        </ul>
      </div>
    </nav>
  </header>
  <main id="main">
    <section class="section">
      <div class="container container-prose">
        <a class="back-link" href="/#writing">← all writing</a>
        <article class="prose">
          <h1>${escapeHtml(post.title)}</h1>
          <p class="post-date"><time datetime="${escapeHtml(post.date)}">${escapeHtml(formatPostDate(post.date))}</time> · ${minutes} min read</p>
          ${tags.length ? `<p class="post-tags">${tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join("")}</p>` : ""}
          ${bodyHtml}
        </article>
        ${renderPostNav(prev, next)}
      </div>
    </section>
  </main>
  <footer class="site-footer">
    <div class="container footer-inner">
      <p>© <span id="year"></span> skyjrat. Built by hand with plain HTML, CSS &amp; JS.</p>
      <nav class="footer-links" aria-label="Footer">
        <a href="/admin">admin</a>
        <a href="/feed.xml">RSS</a>
        <a href="/privacy">Privacy</a>
        <a href="/#writing">All writing →</a>
      </nav>
    </div>
  </footer>
  ${TRACK_SCRIPT(nonce)}
</body>
</html>`, assetVersion(env));
}

async function handlePost(req, env, nonce) {
  const p = new URL(req.url).pathname;
  if (req.method !== "GET" && req.method !== "HEAD") {
    return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  }
  const m = p.match(/^\/posts\/([A-Za-z0-9][A-Za-z0-9_-]*)(?:\.html)?$/);
  if (!m) return serve404(req, env, nonce);
  const slug = m[1];
  if (p.endsWith(".html")) {
    const to = new URL(`/posts/${slug}`, req.url);
    to.search = new URL(req.url).search;
    return new Response(null, { status: 301, headers: { location: to.toString() } });
  }
  if (req.method === "HEAD") {
    // HEAD must mirror GET's status, so check the post actually exists
    // instead of answering 200 for every well-formed slug.
    if (!env.DB) return new Response(null, { status: 503 });
    try {
      await ensureSchema(env.DB);
      await ensureSeed(env.DB);
      const post = await env.DB.prepare("SELECT slug, title, excerpt, date, body, tags FROM posts WHERE slug = ? AND status = 'published'").bind(slug).first();
      return new Response(null, { status: post ? 200 : 404 });
    } catch (err) {
      console.error(`post HEAD failed for ${slug}:`, err);
      return new Response(null, { status: postCache.has(slug) ? 200 : 503 });
    }
  }
  if (!env.DB) return new Response("temporarily unavailable", { status: 503 });
  try {
    await ensureSchema(env.DB);
    await ensureSeed(env.DB);
    const [post, listRes] = await Promise.all([
      env.DB.prepare("SELECT slug, title, excerpt, date, body, tags FROM posts WHERE slug = ? AND status = 'published'").bind(slug).first(),
      env.DB.prepare("SELECT slug, title, date FROM posts WHERE status = 'published' ORDER BY date DESC, slug ASC").all(),
    ]);
    if (!post) return serve404(req, env, nonce);
    const idx = listRes.results.findIndex((r) => r.slug === slug);
    const prev = idx > 0 ? listRes.results[idx - 1] : null;
    const next = idx >= 0 && idx < listRes.results.length - 1 ? listRes.results[idx + 1] : null;
    postCache.set(slug, { post, prev, next });
    const dims = await imageDimensionsForBody(env, post.body);
    return new Response(injectNonce(postPage(post, prev, next, nonce, renderMarkdown(post.body, dims), readingMinutes(post.body), firstPostImage(post.body), env), nonce), {
      status: 200,
      headers: { "content-type": "text/html; charset=utf-8" },
    });
  } catch (err) {
    console.error(`post render failed for ${slug}:`, err);
    const cached = postCache.get(slug);
    if (cached) {
      const dims = await imageDimensionsForBody(env, cached.post.body);
      return new Response(injectNonce(postPage(cached.post, cached.prev, cached.next, nonce, renderMarkdown(cached.post.body, dims), readingMinutes(cached.post.body), firstPostImage(cached.post.body), env), nonce), {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    }
    return new Response("temporarily unavailable", { status: 503 });
  }
}

function formatRfc822(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso || "");
  if (!m) return new Date().toUTCString().replace("GMT", "+0000");
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 12, 0, 0));
  return d.toUTCString().replace("GMT", "+0000");
}

async function handleFeed(req, env) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  }
  if (!env.DB) return new Response("temporarily unavailable", { status: 503 });
  try {
    await ensureSchema(env.DB);
    await ensureSeed(env.DB);
    const res = await env.DB.prepare("SELECT slug, title, excerpt, date, tags FROM posts WHERE status = 'published' ORDER BY date DESC, slug ASC").all();
    const items = res.results
      .map((po) => `    <item>\n      <title>${escapeHtml(po.title)}</title>\n      <link>https://skyjrat.com/posts/${escapeHtml(po.slug)}</link>\n      <guid isPermaLink="true">https://skyjrat.com/posts/${escapeHtml(po.slug)}</guid>\n      <pubDate>${formatRfc822(po.date)}</pubDate>\n      <description>${escapeHtml(po.excerpt || po.title)}</description>${parseTags(po.tags).map((t) => `\n      <category>${escapeHtml(t)}</category>`).join("")}\n    </item>`)
      .join("\n");
    const body = `<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">\n  <channel>\n    <title>skyjrat</title>\n    <link>https://skyjrat.com/</link>\n    <description>Projects and writing.</description>\n    <language>en</language>\n    <lastBuildDate>${formatRfc822(res.results[0]?.date)}</lastBuildDate>\n    <atom:link href="https://skyjrat.com/feed.xml" rel="self" type="application/rss+xml" />\n${items ? items + "\n" : ""}  </channel>\n</rss>`;
    // HEAD: same headers, no body.
    return new Response(req.method === "HEAD" ? null : body, { headers: { "content-type": "application/rss+xml; charset=utf-8" } });
  } catch (err) {
    console.error("feed render failed:", err);
    return new Response("temporarily unavailable", { status: 503 });
  }
}

async function handleSitemap(req, env) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  }
  if (!env.DB) return new Response("temporarily unavailable", { status: 503 });
  try {
    await ensureSchema(env.DB);
    await ensureSeed(env.DB);
    const res = await env.DB.prepare("SELECT slug, date FROM posts WHERE status = 'published' ORDER BY date DESC, slug ASC").all();
    const latest = res.results[0]?.date;
    const home = latest ? `  <url>\n    <loc>https://skyjrat.com/</loc>\n    <lastmod>${escapeHtml(latest)}</lastmod>\n  </url>` : "  <url>\n    <loc>https://skyjrat.com/</loc>\n  </url>";
    const posts = res.results
      .map((po) => `  <url>\n    <loc>https://skyjrat.com/posts/${escapeHtml(po.slug)}</loc>\n    <lastmod>${escapeHtml(po.date)}</lastmod>\n  </url>`)
      .join("\n");
    const privacy = `  <url>\n    <loc>https://skyjrat.com/privacy</loc>\n  </url>`;
    const body = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${home}\n${privacy}\n${posts}\n</urlset>`;
    return new Response(req.method === "HEAD" ? null : body, { headers: { "content-type": "application/xml; charset=utf-8" } });
  } catch (err) {
    console.error("sitemap render failed:", err);
    return new Response("temporarily unavailable", { status: 503 });
  }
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
  const parsed = await readJsonLimited(req, LOGIN_MAX_BODY_BYTES);
  if (!parsed.error) password = String(parsed.body?.password ?? "");
  // Malformed / oversized body — treat as a failed attempt (below).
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
    await recordLoginEvent(env.DB, ip, false, req);
    return json({ error: "wrong password" }, 401);
  }

  await recordLoginEvent(env.DB, ip, true, req);
  await env.DB.prepare("DELETE FROM login_attempts WHERE ip = ?").bind(ip).run();

  const token = await issueSession(env.DB, ip);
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

// The admin hub: a landing page listing the private sections, so the
// dashboard no longer lands on traffic by default. Counts come from
// five cheap COUNT queries on the same database.
async function adminHub(env, nonce) {
  const [viewsRes, projectsRes, publishedRes, draftRes, failedLoginsRes] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS n FROM pageviews").first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM projects").first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM posts WHERE status = 'published'").first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM posts WHERE status = 'draft'").first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM login_events WHERE success = 0 AND ts >= ?").bind(Date.now() - 86400000).first(),
  ]);
  const card = (href, title, desc, count, countLabel) => `<a class="card hub-card" href="${href}">
      <span class="hub-count">${count} <span class="hub-count-label">${countLabel}</span></span>
      <h3>${title}</h3>
      <p>${desc}</p>
      <span class="card-link">Open <span class="arrow" aria-hidden="true">→</span></span>
    </a>`;
  return adminShell("skyjrat — admin", `<h1 class="hero-h1">admin<span class="accent-dot">.</span></h1>
    <p class="muted">Pick a section. Everything here is private to this password — nothing on these pages is indexed or linked from the public site.</p>
    <div class="card-grid hub-grid">
      ${card("/admin/traffic", "Traffic", "Where the site gets looked at: page views, top pages, referrers and countries.", viewsRes?.n ?? 0, "views · last 12 months")}
      ${card("/admin/logins", "Logins", "Who has tried to sign in, from where — revoke intruder sessions and block IPs.", failedLoginsRes?.n ?? 0, "failed logins · 24h")}
      ${card("/admin/projects", "Projects", "The project cards on the home page — create, edit, hide, reorder and delete.", projectsRes?.n ?? 0, "projects")}
      ${card("/admin/posts", "Writing", "Posts in Markdown. Drafts stay private until you publish them.", (publishedRes?.n ?? 0) + (draftRes?.n ?? 0), `posts · ${publishedRes?.n ?? 0} published, ${draftRes?.n ?? 0} drafts`)}
    </div>`, nonce, "/admin", env);
}

// ---------------------------------------------------------------------------
// Login audit page — /admin/logins. Lists recent attempts (IP + coarse
// city/country from the edge), live sessions and blocked IPs, with
// actions to revoke a session (or all of an IP's) and to block/unblock
// an IP. Blocking also revokes that IP's sessions immediately.
// ---------------------------------------------------------------------------

function loginsPage(data, nonce, env, error) {
  const blockedIps = new Set(data.blocked.map((b) => b.ip));
  const sessionIps = new Set(data.sessions.map((s) => s.ip).filter(Boolean));
  const errHtml = error ? `<ul class="form-errors" role="alert"><li>${escapeHtml(error)}</li></ul>` : "";
  const blockForm = (ip) =>
    `<form method="post" action="/admin/logins/block" class="inline-form js-confirm" data-confirm="Block ${escapeHtml(ip)}? This revokes its sessions and stops it signing in."><input type="hidden" name="ip" value="${escapeHtml(ip)}" /><button class="btn btn-ghost" type="submit">Block IP</button></form>`;
  const unblockForm = (ip) =>
    `<form method="post" action="/admin/logins/unblock" class="inline-form"><input type="hidden" name="ip" value="${escapeHtml(ip)}" /><button class="btn btn-ghost" type="submit">Unblock</button></form>`;
  const revokeIpForm = (ip) =>
    `<form method="post" action="/admin/logins/revoke-ip" class="inline-form js-confirm" data-confirm="Revoke all sessions for ${escapeHtml(ip)}?"><input type="hidden" name="ip" value="${escapeHtml(ip)}" /><button class="btn btn-ghost" type="submit">Revoke sessions</button></form>`;
  // IPs link out to IPinfo for a lookup in a new tab (only when the
  // value is a well-formed IP; anything else stays plain text).
  const ipLink = (ip) =>
    isValidIp(ip)
      ? `<a class="mono" href="https://ipinfo.io/${escapeHtml(ip)}" target="_blank" rel="noopener noreferrer">${escapeHtml(ip)}</a>`
      : `<strong class="mono">${escapeHtml(ip)}</strong>`;

  const eventRows = data.events.length
    ? data.events
        .map((e) => `<li class="admin-row">
      <div class="admin-row-main">
        ${ipLink(e.ip)}
        <span class="muted">${escapeHtml(locationLabel(e.country, e.city))}</span>
        <span class="muted">${escapeHtml(fmtTs(e.ts))}</span>
        <span class="status-badge status-${e.success ? "published" : "draft"}">${e.success ? "success" : "failed"}</span>
      </div>
      <div class="admin-row-actions">
        ${blockedIps.has(e.ip) ? `<span class="status-badge">blocked</span>${unblockForm(e.ip)}` : `${sessionIps.has(e.ip) ? revokeIpForm(e.ip) : ""}${blockForm(e.ip)}`}
      </div>
    </li>`)
        .join("")
    : `<li class="muted">No login attempts recorded yet.</li>`;

  const sessionRows = data.sessions.length
    ? data.sessions
        .map((s) => `<li class="admin-row">
      <div class="admin-row-main">
        ${s.ip ? ipLink(s.ip) : `<strong class="mono">unknown</strong>`}
        <span class="muted">session ${escapeHtml(String(s.token).slice(0, 8))}…</span>
        <span class="muted">created ${escapeHtml(fmtTs(s.created_at))} · expires ${escapeHtml(fmtTs(s.expires_at))}</span>
      </div>
      <div class="admin-row-actions">
        <form method="post" action="/admin/logins/revoke-session" class="inline-form js-confirm" data-confirm="Revoke this session?"><input type="hidden" name="token" value="${escapeHtml(s.token)}" /><button class="btn btn-ghost" type="submit">Revoke</button></form>
        ${s.ip && !blockedIps.has(s.ip) ? revokeIpForm(s.ip) + blockForm(s.ip) : ""}
      </div>
    </li>`)
        .join("")
    : `<li class="muted">No active sessions.</li>`;

  const blockedRows = data.blocked.length
    ? data.blocked
        .map((b) => `<li class="admin-row">
      <div class="admin-row-main">
        ${ipLink(b.ip)}
        <span class="muted">blocked ${escapeHtml(fmtTs(b.created_at))}</span>
      </div>
      <div class="admin-row-actions">${unblockForm(b.ip)}</div>
    </li>`)
        .join("")
    : `<li class="muted">No blocked IPs.</li>`;

  return adminShell(
    "skyjrat — logins",
    `<h1 class="section-title">Logins</h1>
    <p class="muted">Every admin sign-in attempt, most recent first (kept for 90 days). Locations are coarse — city and country from the Cloudflare edge, no coordinates. Blocking an IP revokes its live sessions and stops it signing in; the public site is unaffected.</p>
    ${errHtml}
    <h2 class="section-title">Recent attempts</h2>
    <ul class="admin-list">${eventRows}</ul>
    <div class="section-head">
      <h2 class="section-title">Active sessions</h2>
      ${data.sessions.length ? `<form method="post" action="/admin/logins/revoke-all" class="inline-form js-confirm" data-confirm="Revoke ALL sessions, including your own? You will be signed out."><button class="btn btn-ghost" type="submit">Revoke all sessions</button></form>` : ""}
    </div>
    <ul class="admin-list">${sessionRows}</ul>
    <h2 class="section-title">Blocked IPs</h2>
    <ul class="admin-list">${blockedRows}</ul>
    <p><a href="/admin">← admin hub</a></p>
    <script nonce="${nonce}">document.querySelectorAll("form.js-confirm").forEach(function (f) { f.addEventListener("submit", function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); }); });</script>`,
    nonce,
    "/admin/logins",
    env
  );
}

async function readFormValue(req, key) {
  try {
    const fd = await req.formData();
    const v = fd.get(key);
    return typeof v === "string" ? v.trim() : "";
  } catch {
    return "";
  }
}

const redirectToLogins = (req) => new Response(null, { status: 303, headers: { location: new URL("/admin/logins", req.url).href } });
const redirectToLogin = (req) => new Response(null, { status: 303, headers: { location: new URL("/admin/login", req.url).href } });

async function handleLogins(req, url, env, nonce, currentToken) {
  const p = url.pathname;
  if (p === "/admin/logins" && req.method === "GET") {
    return loginsPage(await fetchLoginEvents(env.DB), nonce, env);
  }
  if (p === "/admin/logins/block" && req.method === "POST") {
    const ip = await readFormValue(req, "ip");
    if (!isValidIp(ip)) return loginsPage(await fetchLoginEvents(env.DB), nonce, env, "That does not look like a valid IP address.");
    await blockIp(env.DB, ip);
    return ip === clientIp(req) ? redirectToLogin(req) : redirectToLogins(req);
  }
  if (p === "/admin/logins/unblock" && req.method === "POST") {
    const ip = await readFormValue(req, "ip");
    if (isValidIp(ip)) await unblockIp(env.DB, ip);
    return redirectToLogins(req);
  }
  if (p === "/admin/logins/revoke-session" && req.method === "POST") {
    const token = await readFormValue(req, "token");
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(token)) {
      return loginsPage(await fetchLoginEvents(env.DB), nonce, env, "Invalid session identifier.");
    }
    await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
    return token === currentToken ? redirectToLogin(req) : redirectToLogins(req);
  }
  if (p === "/admin/logins/revoke-all" && req.method === "POST") {
    // Every session, including the admin's own — they will be signed
    // out too, hence the redirect to the login page.
    await env.DB.prepare("DELETE FROM sessions").run();
    return redirectToLogin(req);
  }
  if (p === "/admin/logins/revoke-ip" && req.method === "POST") {
    const ip = await readFormValue(req, "ip");
    if (!isValidIp(ip)) return loginsPage(await fetchLoginEvents(env.DB), nonce, env, "That does not look like a valid IP address.");
    await env.DB.prepare("DELETE FROM sessions WHERE ip = ?").bind(ip).run();
    return ip === clientIp(req) ? redirectToLogin(req) : redirectToLogins(req);
  }
  return new Response("Not found", { status: 404 });
}

// ---------------------------------------------------------------------------
// Admin panel router
// ---------------------------------------------------------------------------

function blockedPage(nonce, env) {
  const res = html(
    PAGE_SHELL(
      "skyjrat — access blocked",
      `<main class="private-main">
  <div class="auth-card">
    <h1>blocked<span class="accent-dot">.</span></h1>
    <p class="muted">This IP has been blocked from the admin area.</p>
    <p class="auth-back"><a href="/">← back to the site</a></p>
  </div>
</main>`,
      nonce,
      env
    )
  );
  return new Response(res.body, { status: 403, headers: res.headers });
}

async function handleAdmin(req, url, env, nonce) {
  const p = url.pathname;

  if (!env.DB) {
    console.error("admin: env.DB binding is missing");
    return json({ error: "admin panel is unavailable (database binding missing)" }, 503);
  }
  // Schema only here: it is idempotent DDL, cached per isolate, and
  // needed for the login/session lookups below even for anonymous
  // requests. Seeding is deferred until a session is proven (below),
  // so anonymous /admin hits never write seed rows.
  await ensureSchema(env.DB);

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

  // Blocked IPs get 403 everywhere in the admin area (logout above is
  // the exception, so a blocked browser can still clear its cookie).
  if (await isBlocked(env.DB, clientIp(req))) {
    if (p === "/admin/login" && req.method === "POST") return json({ error: "access blocked" }, 403);
    if (req.method === "HEAD") return new Response(null, { status: 403 });
    return blockedPage(nonce, env);
  }

  if (p === "/admin/login" && req.method === "GET") return loginPage(undefined, nonce, env);
  if (p === "/admin/login" && req.method === "HEAD") {
    // Headers-only, as HEAD promises; the body would be dropped anyway.
    return new Response(null, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
  }
  // `await` matters: a bare `return promise` inside try/catch does not
  // trigger the catch when the promise rejects.
  if (p === "/admin/login" && req.method === "POST") return await handleLogin(req, env);

  const token = await getSessionToken(req, env.DB);
  if (!token) return Response.redirect(new URL("/admin/login", url), 302);
  // Seed on first authenticated visit too, so the panel shows the
  // initial content even if no public page has been requested yet
  // (marker-guarded, no-op after the first successful seed).
  await ensureSeed(env.DB);
  if ((p === "/admin" || p === "/admin/") && url.searchParams.get("range")) {
    // Legacy dashboard URL: the traffic view now lives at /admin/traffic.
    return Response.redirect(new URL("/admin/traffic?range=" + encodeURIComponent(url.searchParams.get("range")), url), 302);
  }
  if (p === "/admin" || p === "/admin/") {
    return adminHub(env, nonce);
  }
  if (p === "/admin/traffic") {
    const stats = await fetchStats(env.DB, url.searchParams.get("range"));
    return adminPage(stats, nonce, env);
  }
  if (p === "/admin/logins" || p.startsWith("/admin/logins/")) {
    return await handleLogins(req, url, env, nonce, token);
  }
  if (p === "/admin/projects" || p.startsWith("/admin/projects/")) {
    return await handleProjects(req, url, env, nonce);
  }
  if (p === "/admin/posts" || p.startsWith("/admin/posts/")) {
    return await handlePosts(req, url, env, nonce);
  }
  if (p === "/admin/images") {
    return await handleImageUpload(req, env);
  }
  return new Response("Not found", { status: 404 });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

// Daily retention prune (see "triggers" in wrangler.jsonc). Each
// statement is IF NOT EXISTS-independent and run individually, like
// ensureSchema, so one failing delete cannot stop the others. This
// makes retention real rather than opportunistic: without it, rows
// only ever disappear when the next relevant request happens.
async function pruneOldData(db) {
  await ensureSchema(db);
  const now = Date.now();
  const statements = [
    ["DELETE FROM pageviews WHERE ts < ?", now - 365 * 86400000], // 12 months
    ["DELETE FROM login_events WHERE ts < ?", now - 90 * 86400000], // 90 days
    ["DELETE FROM login_attempts WHERE ts < ?", now - ATTEMPT_WINDOW_MS], // 15 minutes
    ["DELETE FROM contact_attempts WHERE ts < ?", now - CONTACT_WINDOW_MS], // 1 hour
    ["DELETE FROM sessions WHERE expires_at < ?", now], // expired sessions
  ];
  for (const [sql, cutoff] of statements) {
    try {
      await db.prepare(sql).bind(cutoff).run();
    } catch (err) {
      console.error("retention prune failed:", sql, err);
    }
  }
}

export default {
  async scheduled(_event, env) {
    if (!env.DB) return;
    await pruneOldData(env.DB);
  },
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
      } else if (p === "/" || p === "/index.html") {
        res = await handleHome(req, env, nonce);
      } else if (p === "/feed.xml") {
        res = await handleFeed(req, env);
      } else if (p === "/sitemap.xml") {
        res = await handleSitemap(req, env);
      } else if (p.startsWith("/posts/")) {
        res = await handlePost(req, env, nonce);
      } else if (p.startsWith("/images/")) {
        res = await handleImage(req, env);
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
        // Versioned asset URLs are immutable by construction (the ?v=
        // query carries the deploy SHA), so cache them aggressively.
        // Unversioned requests keep whatever headers the assets
        // platform sends, so nothing depends on this alone.
        if ((type.includes("text/css") || type.includes("javascript")) && url.searchParams.has("v")) {
          res = new Response(res.body, { status: res.status, statusText: res.statusText, headers: res.headers });
          res.headers.set("cache-control", "public, max-age=31536000, immutable");
        }
        if (req.method === "GET" && type.includes("text/html")) {
          const stamped = versionAssetUrls(injectNonce(injectStaticSnippets(await res.text(), nonce), nonce), assetVersion(env));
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
  assetVersion,
  base64url,
  base64urlToBytes,
  bucketReferrer,
  buildCSP,
  buildHourlySeries,
  buildSeries,
  escapeHtml,
  fmtDay,
  formatRfc822,
  getAuthConfig,
  getSessionToken,
  hashToken,
  inBurst,
  injectNonce,
  injectStaticSnippets,
  issueSession,
  formatPostDate,
  isSafeUrl,
  readingMinutes,
  renderMarkdown,
  validateContact,
  validateProject,
  validatePost,
  validateImageUpload,
  firstPostImage,
  imageDimensionsForBody,
  imageMagicMatches,
  parseImageDimensions,
  slugify,
  normalizeTrackPath,
  trackAllowed,
  verifyPassword,
  clientLocation,
  isValidIp,
  versionAssetUrls,
};
