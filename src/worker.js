/* =====================================================================
   skyjrat — personal site (dynamic)

   One Worker serves everything:
     /            → public site (static assets: current design)
     /css, /js…   → static assets
     (unknown)    → styled 404 page (asset, via not_found_handling)
     /hub         → private hub (session required) — blank page for now
     /hub/login   → password login (public form, rate-limited)
     /hub/logout  → ends the session

   `run_worker_first` routes *all* requests through this Worker first so it
   can attach security headers to public responses too (see
   withSecurityHeaders). Public requests are then forwarded to the static
   assets binding and never touch D1 — the public site has no database
   dependency, even if the database binding is missing or broken.

   Private area protection (defense layers):
     1. PBKDF2-SHA-512 password, checked in the Worker — salt/iterations/
        digest arrive as bindings (PW_*), never shipped to the browser
     2. brute-force rate limiting per trusted edge IP (D1)
     3. opaque session tokens in D1, HttpOnly+Secure+SameSite=Strict cookie
        with a 30-day expiry
   Everything under /hub is unreachable without a valid session; the
   private content (currently just this page) is produced by code, not
   exposed as files.

   Phase 2 will add: analytics dashboard, the editor, private pages, export.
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
// See README → "Hub administration" for how to change the password.
//
// History note: the initial salt/digest used to live here as constants;
// this repository is public, so treat the original password as known and
// rotate it via the secrets.

const MAX_PASSWORD_LEN = 256; // bounds PBKDF2 CPU cost on the login endpoint
const SESSION_TTL_SEC = 30 * 24 * 3600; // 30 days
const MAX_ATTEMPTS = 10; // failed logins allowed per IP…
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000; // …per 15-minute window

// ---------------------------------------------------------------------------
// Schema — applied automatically on first request
// ---------------------------------------------------------------------------

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS login_attempts (ip TEXT NOT NULL, ts INTEGER NOT NULL)",
];

let schemaReady = false; // per-isolate flag

async function ensureSchema(db) {
  if (schemaReady) return;
  try {
    await db.prepare("SELECT 1 FROM sessions LIMIT 1").run();
    schemaReady = true;
  } catch {
    await db.batch(SCHEMA);
    schemaReady = true;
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
function getAuthConfig(env) {
  const salt = env.PW_SALT_B64URL;
  const digest = env.PW_DIGEST_B64URL;
  const iterations = Number(env.PW_ITERATIONS);
  if (!salt || !digest || !Number.isInteger(iterations) || iterations < 1000) return null;
  return { salt: base64urlToBytes(salt), iterations, digest: base64urlToBytes(digest) };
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
  // Constant-time comparison.
  let diff = digest.length === expected.length ? 0 : 1;
  for (let i = 0; i < expected.length; i++) diff |= digest[i] ^ expected[i];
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
    .bind(token, Date.now())
    .first();
  return row ? row.token : null;
}

async function issueSession(db) {
  const token = randomToken();
  const now = Date.now();
  await db
    .prepare("INSERT INTO sessions (token, created_at, expires_at) VALUES (?, ?, ?)")
    .bind(token, now, now + SESSION_TTL_SEC * 1000)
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
// Security headers — attached to every response (public and hub)
// ---------------------------------------------------------------------------

// The site makes zero third-party requests, so a narrow 'self' policy is
// sufficient. Inline scripts (theme pre-paint in <head>, the login form)
// require 'unsafe-inline'; 'self' assets are everything else.
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'", // the hub page uses one inline style
  "img-src 'self' data:", // the favicon is a data: URI
  "font-src 'self'",
  "connect-src 'self'", // the login fetch is same-origin
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

function withSecurityHeaders(res) {
  const headers = new Headers(res.headers);
  headers.set("content-security-policy", CSP);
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
// Pages
// ---------------------------------------------------------------------------

const PAGE_SHELL = (title, body) => `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <meta name="robots" content="noindex, nofollow" />
  <link rel="stylesheet" href="/css/styles.css" />
  <script>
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
  </script>
</head>
<body>
${body}
</body>
</html>`;

function loginPage(error) {
  return html(
    PAGE_SHELL(
      "skyjrat — sign in",
      `<main class="private-main">
  <div class="auth-card">
    <h1>skyjrat<span class="accent-dot">.</span></h1>
    <p class="muted">This area is private. Enter your password.</p>
    <form id="login-form">
      <input type="password" id="pw" name="password" required autofocus autocomplete="current-password" placeholder="password" />
      <button class="btn btn-primary" type="submit">Unlock</button>
    </form>
    <p class="auth-error" id="err" role="alert">${error ? escapeHtml(error) : ""}</p>
    <p class="auth-back"><a href="/">← back to the site</a></p>
  </div>
</main>
<script>
  var form = document.getElementById("login-form");
  var err = document.getElementById("err");
  form.addEventListener("submit", function (e) {
    e.preventDefault();
    err.textContent = "";
    fetch("/hub/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ password: document.getElementById("pw").value }),
    })
      .then(function (r) {
        if (r.ok) { location.href = "/hub"; }
        else
          return r
            .json()
            .catch(function () { return { error: "something went wrong" }; })
            .then(function (d) { err.textContent = d.error; });
      })
      .catch(function () { err.textContent = "network error"; });
  });
</script>`
    )
  );
}

function hubPage() {
  return html(
    PAGE_SHELL(
      "skyjrat — hub",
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
<main id="main" class="hub-page">
  <section class="section" style="min-height: 55vh">
    <div class="container">
      <h1 class="hero-h1">hub<span class="accent-dot">.</span></h1>
      <p class="muted">This is your private space. It's a blank page for now — the editor and your personal pages land here in the next phase.</p>
      <div class="hero-actions">
        <a class="btn btn-ghost" href="/">back to the site</a>
        <button class="btn btn-primary" id="logout" type="button">log out</button>
      </div>
    </div>
  </section>
</main>
<script>
  document.getElementById("logout").addEventListener("click", function () {
    fetch("/hub/logout", { method: "POST" }).then(function () { location.href = "/"; });
  });
  var t = document.getElementById("theme-toggle");
  if (t) t.addEventListener("click", function () {
    var d = document.documentElement;
    var next = d.getAttribute("data-theme") === "dark" ? "light" : "dark";
    d.setAttribute("data-theme", next);
    try { localStorage.setItem("theme", next); } catch (e) {}
  });
</script>`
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
    console.error("hub: PW_* bindings missing or invalid — refusing login");
    return json({ error: "hub is misconfigured" }, 503);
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
      location: new URL("/hub", req.url).href,
      "set-cookie": `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL_SEC}`,
    },
  });
}

// ---------------------------------------------------------------------------
// Hub router
// ---------------------------------------------------------------------------

async function handleHub(req, url, env) {
  const p = url.pathname;

  if (!env.DB) {
    console.error("hub: env.DB binding is missing");
    return json({ error: "hub is unavailable (database binding missing)" }, 503);
  }
  await ensureSchema(env.DB);

  if (p === "/hub/login" && req.method === "GET") return loginPage();
  // `await` matters: a bare `return promise` inside try/catch does not
  // trigger the catch when the promise rejects.
  if (p === "/hub/login" && req.method === "POST") return await handleLogin(req, env);

  if (p === "/hub/logout" && req.method === "POST") {
    const token = readSessionCookie(req);
    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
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
  if (!token) return Response.redirect(new URL("/hub/login", url), 302);
  if (p === "/hub" || p === "/hub/") return hubPage();
  return new Response("Not found", { status: 404 });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    const isHub = p.startsWith("/hub");

    let res;
    try {
      if (isHub) {
        res = await handleHub(req, url, env);
      } else if (!env.ASSETS) {
        console.error("public: env.ASSETS binding is missing");
        res = new Response("internal error (assets binding missing)", { status: 500 });
      } else {
        // Public site: straight to the static assets platform. The platform
        // caches these; the Worker itself does no work beyond forwarding.
        res = await env.ASSETS.fetch(req);
      }
    } catch (err) {
      // Never echo exception details to clients — log them here.
      console.error(`${req.method} ${p} failed:`, err);
      res = isHub
        ? json({ error: "internal error — try again later" }, 500)
        : new Response("Internal error", { status: 500 });
    }

    return withSecurityHeaders(res);
  },
};
