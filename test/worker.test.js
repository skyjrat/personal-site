// Unit tests for src/worker.js — run with `npm test` (node --test).
// Zero dependencies: Node's built-in test runner + assert only.
// The Worker module has no top-level side effects, so it imports cleanly
// under Node (WebCrypto is available globally since Node 19).

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, pbkdf2Sync, randomBytes } from "node:crypto";
import {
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
  injectNonce,
  issueSession,
  trackAllowed,
  verifyPassword,
} from "../src/worker.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeAuth(password = "correct horse battery staple", iterations = 1000) {
  const salt = randomBytes(16);
  const digest = pbkdf2Sync(password, salt, iterations, 32, "sha512");
  return {
    salt: new Uint8Array(salt),
    digest: new Uint8Array(digest),
    iterations,
  };
}

function envFromAuth(auth) {
  const b64 = (buf) => Buffer.from(buf).toString("base64url");
  return {
    PW_SALT_B64URL: b64(auth.salt),
    PW_DIGEST_B64URL: b64(auth.digest),
    PW_ITERATIONS: String(auth.iterations),
  };
}

function todayKey() {
  return new Date().toISOString().slice(0, 10);
}

// Minimal D1 stand-in covering only the statements issueSession /
// getSessionToken issue. Rows are keyed by stored (hashed) token.
class FakeDB {
  constructor() {
    this.sessions = new Map(); // hash -> { created_at, expires_at }
  }
  prepare(sql) {
    const db = this;
    const stmt = {
      _args: [],
      bind(...args) {
        stmt._args = args;
        return stmt;
      },
      async run() {
        if (sql.startsWith("INSERT INTO sessions")) {
          const [token, created_at, expires_at] = stmt._args;
          db.sessions.set(token, { created_at, expires_at });
        } else if (sql.startsWith("DELETE FROM sessions WHERE expires_at")) {
          for (const [k, v] of db.sessions) {
            if (v.expires_at < stmt._args[0]) db.sessions.delete(k);
          }
        } else if (sql.startsWith("DELETE FROM sessions WHERE token")) {
          db.sessions.delete(stmt._args[0]);
        }
        return { success: true };
      },
      async first() {
        if (sql.startsWith("SELECT token FROM sessions")) {
          const [token, now] = stmt._args;
          const row = db.sessions.get(token);
          return row && row.expires_at > now ? { token } : null;
        }
        return null;
      },
    };
    return stmt;
  }
}

function reqWithCookie(token) {
  return new Request("https://skyjrat.com/admin", {
    headers: { cookie: `sid=${token}` },
  });
}

// ---------------------------------------------------------------------------
// CSP / nonce
// ---------------------------------------------------------------------------

test("buildCSP uses a nonce and no unsafe-inline", () => {
  const csp = buildCSP("test-nonce-123");
  assert.match(csp, /script-src 'self' 'nonce-test-nonce-123'/);
  assert.match(csp, /style-src 'self'/);
  assert.match(csp, /object-src 'none'/);
  assert.doesNotMatch(csp, /unsafe-inline/);
});

test("injectNonce stamps inline scripts and styles, leaves src scripts alone", () => {
  const html = [
    '<script>(function(){})();</script>',
    '<script src="/js/main.js" defer></script>',
    '<script type="module">export {};</script>',
    "<style>.a { color: red; }</style>",
    '<script nonce="existing">x()</script>',
  ].join("\n");
  const out = injectNonce(html, "NONCE");
  assert.match(out, /<script nonce="NONCE">\(function/);
  assert.match(out, /<script src="\/js\/main.js" defer><\/script>/);
  assert.match(out, /<script type="module" nonce="NONCE">/);
  assert.match(out, /<style nonce="NONCE">/);
  assert.match(out, /<script nonce="existing">/); // already-stamped: untouched
});

test("injectNonce leaves markup without scripts unchanged", () => {
  assert.equal(injectNonce("<p>hello</p>", "N"), "<p>hello</p>");
});

// ---------------------------------------------------------------------------
// Small pure helpers
// ---------------------------------------------------------------------------

test("escapeHtml escapes all five special characters", () => {
  assert.equal(
    escapeHtml(`<a href="x">&'</a>`),
    "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
  );
  assert.equal(escapeHtml("plain"), "plain");
  assert.equal(escapeHtml(42), "42");
});

test("base64url round-trips arbitrary bytes", () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
  assert.deepEqual(base64urlToBytes(base64url(bytes)), bytes);
  assert.doesNotMatch(base64url(bytes), /[+/=]/);
});

test("fmtDay formats a timestamp as a UTC date", () => {
  assert.equal(fmtDay(Date.UTC(2026, 11, 19)), "2026-12-19");
  assert.equal(fmtDay(0), "1970-01-01");
});

test("buildSeries fills zero days and preserves recorded counts", () => {
  assert.equal(buildSeries([], 28).length, 28);
  assert.ok(buildSeries([], 7).every((d) => d.n === 0));
  const series = buildSeries([{ d: todayKey(), n: "5" }], 3);
  assert.equal(series.length, 3);
  assert.equal(series[2].d, todayKey());
  assert.equal(series[2].n, 5);
  assert.equal(series[0].n, 0);
});

// ---------------------------------------------------------------------------
// Referrer bucketing
// ---------------------------------------------------------------------------

test("bucketReferrer buckets known hosts and drops everything else", () => {
  const own = "skyjrat.com";
  assert.equal(bucketReferrer("", own), "direct");
  assert.equal(bucketReferrer("https://skyjrat.com/", own), "this site");
  assert.equal(bucketReferrer("https://www.github.com/skyjrat", own), "github");
  assert.equal(bucketReferrer("https://user.github.io/x", own), "github");
  assert.equal(bucketReferrer("https://x.com/home", own), "x / twitter");
  assert.equal(bucketReferrer("https://twitter.com/a", own), "x / twitter");
  assert.equal(bucketReferrer("https://news.ycombinator.com/item?id=1", own), "hacker news");
  assert.equal(bucketReferrer("https://www.reddit.com/r/x", own), "reddit");
  assert.equal(bucketReferrer("https://mastodon.social/@a", own), "mastodon");
  assert.equal(bucketReferrer("https://www.linkedin.com/in/a", own), "linkedin");
  assert.equal(bucketReferrer("https://www.google.co.uk/search?q=skyjrat", own), "search");
  assert.equal(bucketReferrer("https://duckduckgo.com/?q=x", own), "search");
  assert.equal(bucketReferrer("https://example.com/?secret=1", own), "other");
  assert.equal(bucketReferrer("not a url", own), "other");
});

// ---------------------------------------------------------------------------
// Auth config + password verification
// ---------------------------------------------------------------------------

test("getAuthConfig accepts a well-formed binding set", () => {
  const auth = makeAuth();
  const cfg = getAuthConfig(envFromAuth(auth));
  assert.ok(cfg);
  assert.equal(cfg.iterations, 1000);
  assert.deepEqual(cfg.salt, auth.salt);
  assert.deepEqual(cfg.digest, auth.digest);
});

test("getAuthConfig fails closed (null, never throws) on bad bindings", () => {
  const good = envFromAuth(makeAuth());
  assert.equal(getAuthConfig({}), null);
  assert.equal(getAuthConfig({ ...good, PW_SALT_B64URL: "" }), null);
  assert.equal(getAuthConfig({ ...good, PW_SALT_B64URL: "not-valid-base64!!" }), null);
  assert.equal(getAuthConfig({ ...good, PW_DIGEST_B64URL: "not-valid-base64!!" }), null);
  assert.equal(getAuthConfig({ ...good, PW_ITERATIONS: "999" }), null);
  assert.equal(getAuthConfig({ ...good, PW_ITERATIONS: "600001" }), null);
  assert.equal(getAuthConfig({ ...good, PW_ITERATIONS: "3000.5" }), null);
  assert.equal(getAuthConfig({ ...good, PW_ITERATIONS: "abc" }), null);
  // 16-byte digest: verifyPassword derives 256 bits, so this can never match.
  const shortDigest = { ...good, PW_DIGEST_B64URL: Buffer.alloc(16).toString("base64url") };
  assert.equal(getAuthConfig(shortDigest), null);
  // 8-byte salt: below the minimum.
  const shortSalt = { ...good, PW_SALT_B64URL: Buffer.alloc(8).toString("base64url") };
  assert.equal(getAuthConfig(shortSalt), null);
});

test("verifyPassword accepts the right password and rejects others", async () => {
  const auth = makeAuth("hunter2 is not enough");
  assert.equal(await verifyPassword("hunter2 is not enough", auth), true);
  assert.equal(await verifyPassword("hunter2", auth), false);
  assert.equal(await verifyPassword("", auth), false);
});

test("verifyPassword never matches a digest of the wrong length", async () => {
  const auth = makeAuth();
  assert.equal(await verifyPassword("correct horse battery staple", { ...auth, digest: auth.digest.slice(0, 16) }), false);
  assert.equal(await verifyPassword("correct horse battery staple", { ...auth, digest: new Uint8Array([...auth.digest, 0]) }), false);
});

// ---------------------------------------------------------------------------
// Sessions (hashed at rest)
// ---------------------------------------------------------------------------

test("hashToken is SHA-256 base64url of the raw token", async () => {
  const expected = createHash("sha256").update("abc").digest("base64url");
  assert.equal(await hashToken("abc"), expected);
});

test("issueSession stores only the hash; getSessionToken accepts the raw cookie", async () => {
  const db = new FakeDB();
  const raw = await issueSession(db);
  const [stored] = [...db.sessions.keys()];
  assert.notEqual(stored, raw);
  assert.equal(stored, await hashToken(raw));
  assert.equal(await getSessionToken(reqWithCookie(raw), db), stored);
  assert.equal(await getSessionToken(reqWithCookie("wrong-token"), db), null);
  assert.equal(await getSessionToken(new Request("https://skyjrat.com/admin"), db), null);
});

test("expired sessions do not authenticate", async () => {
  const db = new FakeDB();
  const raw = "expired-token";
  db.sessions.set(await hashToken(raw), { created_at: 0, expires_at: 1 });
  assert.equal(await getSessionToken(reqWithCookie(raw), db), null);
});

// ---------------------------------------------------------------------------
// /track flood valve
// ---------------------------------------------------------------------------

test("trackAllowed permits up to the limit, then blocks", () => {
  const ip = `test-${Date.now()}-${Math.random()}`;
  for (let i = 0; i < 200; i++) assert.equal(trackAllowed(ip), true);
  assert.equal(trackAllowed(ip), false);
  assert.equal(trackAllowed(`${ip}-other`), true);
});
