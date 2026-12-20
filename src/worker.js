/* =====================================================================
   skyjrat — personal site (dynamic)

   One Worker serves everything:
     /            → public site (static assets: current design)
     /css, /js…   → static assets
     /hub         → private hub (session required) — blank page for now
     /hub/login   → password login (public form, rate-limited)
     /hub/logout  → ends the session

   Private area protection (defense layers):
     1. PBKDF2-SHA-512 password hash (checked in the worker — never stored in
        the clear, never shipped to the browser)
     2. brute-force rate limiting per IP (D1)
     3. opaque session tokens in D1, HttpOnly+Secure+SameSite=Strict cookie
        with a 30-day expiry
   Everything under /hub is unreachable without a valid session; the
   private content (currently just this page) is produced by code, not
   exposed as files.

   Phase 2 will add: content in D1, the editor, private pages, export.

   Diagnostics (PoC): unhandled errors return the failure message in the
   response body so production problems are readable via curl. Hardening
   idea for later: log-only + generic 500 on public paths.
   ===================================================================== */

// ---------------------------------------------------------------------------
// Auth constants
// ---------------------------------------------------------------------------

// Initial hub password, PBKDF2-SHA-512 (3,000 iterations, 16-byte salt,
// 32-byte digest). Pure WebCrypto — no WASM or dependencies in the bundle.
// (hash-wasm/argon2id was replaced: its WASM load misbehaved on the deployed
// runtime and 1101'd every login request.)
// PoC: changing the password is a code change + deploy. Phase 2 moves this
// into the database with a change-UI in the hub.
const PW_SALT_B64URL = "3iDJqbywhbLEi51S8Bm28g";
const PW_ITERATIONS = 3000;
const PW_DIGEST_B64URL = "nBUxYLHQAPdHzZtzUbXt1nu0cKDC_ppOGToyGYZ64IQ";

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

function clientIp(req) {
  return (
    req.headers.get("CF-Connecting-IP") ||
    req.headers.get("x-forwarded-for") ||
    "unknown"
  );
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

// PBKDF2-SHA-512 via WebCrypto (no WASM). A few ms of CPU — comfortably
// inside the per-request CPU budget.
async function verifyPassword(password) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: base64urlToBytes(PW_SALT_B64URL), iterations: PW_ITERATIONS, hash: "SHA-512" },
    key,
    256
  );
  const digest = new Uint8Array(bits);
  const expected = base64urlToBytes(PW_DIGEST_B64URL);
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
<main id="main">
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

  // Always verify (constant work), even for empty input.
  let ok = false;
  try {
    ok = await verifyPassword(password);
  } catch (err) {
    console.error("password check failed:", err);
    return json({ error: "password check failed" }, 500);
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
// Router
// ---------------------------------------------------------------------------

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    const isHub = p.startsWith("/hub");

    try {
      // --- private hub -------------------------------------------------------
      // D1 is only needed for the hub — the public site must work even if
      // the database (or its binding) is broken.
      if (isHub) {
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

      // --- public site ---------------------------------------------------------
      if (!env.ASSETS) {
        console.error("public: env.ASSETS binding is missing");
        return new Response("internal error (assets binding missing)", { status: 500 });
      }
      return await env.ASSETS.fetch(req);
    } catch (err) {
      console.error(`${req.method} ${p} failed:`, err);
      const msg = err instanceof Error ? err.message : String(err);
      return isHub
        ? json({ error: `hub error: ${msg}` }, 500)
        : new Response(`internal error: ${msg}`, { status: 500 });
    }
  },
};
