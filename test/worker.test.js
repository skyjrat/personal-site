// Unit tests for src/worker.js — run with `npm test` (node --test).
// Zero dependencies: Node's built-in test runner + assert only.
// The Worker module has no top-level side effects, so it imports cleanly
// under Node (WebCrypto is available globally since Node 19).

import { test } from "node:test";
import worker from "../src/worker.js";
import assert from "node:assert/strict";
import { createHash, pbkdf2Sync, randomBytes } from "node:crypto";
import {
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
  normalizeTrackPath,
  trackAllowed,
  formatPostDate,
  isSafeUrl,
  clientLocation,
  isValidIp,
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
  verifyPassword,
  versionAssetUrls,
} from "../src/worker.js";
import { renderMarkdown as renderMarkdownAsset } from "../src/assets/js/markdown.js";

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

test("versionAssetUrls stamps ?v= on CSS/JS only and normalises to root-relative", () => {
  assert.equal(
    versionAssetUrls('<link rel="stylesheet" href="css/styles.css" /><script src="js/main.js" defer></script>', "abc123"),
    '<link rel="stylesheet" href="/css/styles.css?v=abc123" /><script src="/js/main.js?v=abc123" defer></script>'
  );
  assert.equal(
    versionAssetUrls('<link rel="stylesheet" href="/css/styles.css" /><script type="module" src="/js/markdown.js"></script>', "v9"),
    '<link rel="stylesheet" href="/css/styles.css?v=v9" /><script type="module" src="/js/markdown.js?v=v9"></script>'
  );
  // Everything else is left alone.
  assert.equal(versionAssetUrls('<img src="/images/abc.png" /> <a href="/feed.xml">RSS</a>', "x"), '<img src="/images/abc.png" /> <a href="/feed.xml">RSS</a>');
  assert.equal(assetVersion({ ASSET_VERSION: "deadbeef" }), "deadbeef");
  assert.equal(assetVersion({}), "dev");
  assert.equal(assetVersion({ ASSET_VERSION: "" }), "dev");
});

test("buildHourlySeries fills 24 hourly buckets and preserves counts", () => {
  const series = buildHourlySeries([]);
  assert.equal(series.length, 24);
  assert.ok(series.every((d) => d.n === 0));
  assert.match(series[0].d, /^\d{4}-\d{2}-\d{2} \d{2}:00$/);
  const nowHour = `${new Date().toISOString().slice(0, 13).replace("T", " ")}:00`;
  assert.equal(series[23].d, nowHour);
  assert.equal(buildHourlySeries([{ d: nowHour, n: "3" }])[23].n, 3);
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
  // Suffix attacks must not match: only real subdomains count.
  assert.equal(bucketReferrer("https://github.com.evil.example/x", own), "other");
  assert.equal(bucketReferrer("https://evilgithub.com/x", own), "other");
  assert.equal(bucketReferrer("https://social.mastodon.xyz/@a", own), "mastodon");
  assert.equal(bucketReferrer("https://www.google.com/search", own), "search");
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

// ---------------------------------------------------------------------------
// Router integration tests — real fetch handler, fake bindings
// ---------------------------------------------------------------------------

class RouterDB {
  constructor() {
    this.sessions = new Map(); // hash -> { created_at, expires_at }
    this.attempts = []; // { ip, ts }
    this.contactAttempts = []; // { ip, ts }
    this.pageviews = []; // { path, ts, country, referrer }
    this.projects = new Map(); // slug -> row
    this.posts = new Map(); // slug -> row
    this.seeded = false;
    this.loginEvents = []; // { id, ip, ts, success, country, city }
    this.blockedIps = new Map(); // ip -> created_at
    this._loginEventSeq = 0;
  }
  prepare(sql) {
    const db = this;
    const stmt = {
      _args: [],
      bind(...args) { stmt._args = args; return stmt; },
      async run() {
        const a = stmt._args;
        if (sql.startsWith("INSERT OR IGNORE INTO seeded")) {
          if (db.seeded) return { success: true, meta: { changes: 0 } };
          db.seeded = true;
          return { success: true, meta: { changes: 1 } };
        }
        if (sql.startsWith("INSERT OR IGNORE INTO projects")) {
          if (db.projects.has(a[0])) return { success: true, meta: { changes: 0 } };
          db.projects.set(a[0], { slug: a[0], title: a[1], blurb: a[2], tags: a[3], url: a[4], sort_order: a[5], visible: a[6], updated_at: a[7] });
          return { success: true, meta: { changes: 1 } };
        }
        if (sql.startsWith("INSERT OR IGNORE INTO posts")) {
          if (db.posts.has(a[0])) return { success: true, meta: { changes: 0 } };
          db.posts.set(a[0], { slug: a[0], title: a[1], excerpt: a[2], date: a[3], body: a[4], status: a[5], created_at: a[6], updated_at: a[7], tags: a[8] || "" });
          return { success: true, meta: { changes: 1 } };
        }
        if (sql.startsWith("INSERT INTO posts")) {
          db.posts.set(a[0], { slug: a[0], title: a[1], excerpt: a[2], date: a[3], body: a[4], status: a[5], created_at: a[6], updated_at: a[7], tags: a[8] || "" });
        } else if (sql.startsWith("UPDATE posts SET slug")) {
          const row = db.posts.get(a[8]);
          if (row) { db.posts.delete(a[8]); db.posts.set(a[0], { ...row, slug: a[0], title: a[1], excerpt: a[2], date: a[3], body: a[4], status: a[5], updated_at: a[6], tags: a[7] || "" }); }
        } else if (sql.startsWith("DELETE FROM posts WHERE slug")) db.posts.delete(a[0]);
        else if (sql.startsWith("INSERT INTO projects")) {
          db.projects.set(a[0], { slug: a[0], title: a[1], blurb: a[2], tags: a[3], url: a[4], sort_order: a[5], visible: a[6], updated_at: a[7] });
        } else if (sql.startsWith("UPDATE projects SET")) {
          const row = db.projects.get(a[7]);
          if (row) Object.assign(row, { title: a[0], blurb: a[1], tags: a[2], url: a[3], sort_order: a[4], visible: a[5], updated_at: a[6] });
        } else if (sql.startsWith("DELETE FROM projects WHERE slug")) db.projects.delete(a[0]);
        else if (sql === "DELETE FROM sessions") db.sessions.clear();
        else if (sql.startsWith("INSERT INTO sessions")) db.sessions.set(a[0], { created_at: a[1], expires_at: a[2], ip: a[3] || "" });
        else if (sql.startsWith("DELETE FROM sessions WHERE expires_at")) {
          for (const [k, v] of db.sessions) if (v.expires_at < a[0]) db.sessions.delete(k);
        } else if (sql.startsWith("DELETE FROM sessions WHERE token")) db.sessions.delete(a[0]);
        else if (sql.startsWith("DELETE FROM sessions WHERE ip")) {
          for (const [k, v] of db.sessions) if (v.ip === a[0]) db.sessions.delete(k);
        } else if (sql.startsWith("INSERT INTO login_events")) db.loginEvents.push({ id: ++db._loginEventSeq, ip: a[0], ts: a[1], success: a[2], country: a[3], city: a[4] });
        else if (sql.startsWith("DELETE FROM login_events")) db.loginEvents = db.loginEvents.filter((r) => r.ts >= a[0]);
        else if (sql.startsWith("INSERT OR REPLACE INTO blocked_ips")) db.blockedIps.set(a[0], a[1]);
        else if (sql.startsWith("DELETE FROM blocked_ips")) db.blockedIps.delete(a[0]);
        else if (sql.startsWith("INSERT INTO login_attempts")) db.attempts.push({ ip: a[0], ts: a[1] });
        else if (sql.startsWith("DELETE FROM login_attempts WHERE ts")) db.attempts = db.attempts.filter((r) => r.ts >= a[0]);
        else if (sql.startsWith("DELETE FROM login_attempts WHERE ip")) db.attempts = db.attempts.filter((r) => r.ip !== a[0]);
        else if (sql.startsWith("INSERT INTO pageviews")) db.pageviews.push({ path: a[0], ts: a[1], country: a[2], referrer: a[3] });
        else if (sql.startsWith("DELETE FROM pageviews")) db.pageviews = db.pageviews.filter((r) => r.ts >= a[0]);
        else if (sql.startsWith("INSERT INTO contact_attempts")) db.contactAttempts.push({ ip: a[0], ts: a[1] });
        else if (sql.startsWith("DELETE FROM contact_attempts WHERE ts")) db.contactAttempts = db.contactAttempts.filter((r) => r.ts >= a[0]);
        // CREATE TABLE / CREATE INDEX: no-op.
        return { success: true };
      },
      async first() {
        const a = stmt._args;
        if (sql.startsWith("SELECT 1 AS ok FROM seeded")) return db.seeded ? { ok: 1 } : null;
        if (sql.startsWith("SELECT 1 AS ok FROM blocked_ips")) return db.blockedIps.has(a[0]) ? { ok: 1 } : null;
        if (sql.startsWith("SELECT COUNT(*) AS n FROM login_events")) return { n: db.loginEvents.filter((r) => r.success === 0 && r.ts >= a[0]).length };
        if (sql.startsWith("SELECT token FROM sessions")) {
          const row = db.sessions.get(a[0]);
          return row && row.expires_at > a[1] ? { token: a[0] } : null;
        }
        if (sql.startsWith("SELECT COUNT(*) AS n FROM login_attempts")) {
          return { n: db.attempts.filter((r) => r.ip === a[0]).length };
        }
        if (sql.startsWith("SELECT COUNT(*) AS n FROM contact_attempts")) {
          return { n: db.contactAttempts.filter((r) => r.ip === a[0]).length };
        }
        if (sql.startsWith("SELECT COUNT(*) AS n, MIN(ts)")) {
          return { n: db.pageviews.length, first: db.pageviews.length ? Math.min(...db.pageviews.map((r) => r.ts)) : null };
        }
        if (sql.startsWith("SELECT COUNT(*) AS n FROM (SELECT DISTINCT")) {
          return { n: new Set(db.pageviews.filter((r) => r.ts >= a[0]).map((r) => r.path)).size };
        }
        if (sql.startsWith("SELECT COUNT(*) AS n FROM projects")) return { n: db.projects.size };
        if (sql.startsWith("SELECT COUNT(*) AS n FROM posts WHERE status = 'published'")) return { n: [...db.posts.values()].filter((r) => r.status === "published").length };
        if (sql.startsWith("SELECT COUNT(*) AS n FROM posts WHERE status = 'draft'")) return { n: [...db.posts.values()].filter((r) => r.status === "draft").length };
        if (sql.startsWith("SELECT COUNT(*) AS n FROM posts")) return { n: db.posts.size };
        if (sql.startsWith("SELECT slug, title, blurb, tags, url, sort_order, visible, updated_at FROM projects WHERE slug")) {
          return db.projects.get(a[0]) || null;
        }
        if (sql.startsWith("SELECT slug, title, excerpt, date, body, status, created_at, updated_at, tags FROM posts WHERE slug")) {
          return db.posts.get(a[0]) || null;
        }
        if (sql.startsWith("SELECT slug, title, excerpt, date, body, tags FROM posts WHERE slug")) {
          const row = db.posts.get(a[0]);
          return row && row.status === "published" ? row : null;
        }
        if (sql.startsWith("SELECT COUNT(*) AS n FROM pageviews")) {
          // Unbound = all-time count (the hub card); bound = since a[0].
          return { n: a[0] === undefined ? db.pageviews.length : db.pageviews.filter((r) => r.ts >= a[0]).length };
        }
        return null;
      },
      async all() {
        if (sql.startsWith("SELECT id, ip, ts, success, country, city FROM login_events")) {
          return { results: [...db.loginEvents].sort((x, y) => y.ts - x.ts || y.id - x.id).slice(0, 100) };
        }
        if (sql.startsWith("SELECT token, ip, created_at, expires_at FROM sessions")) {
          return {
            results: [...db.sessions.entries()]
              .filter(([, v]) => v.expires_at > stmt._args[0])
              .sort(([, x], [, y]) => y.created_at - x.created_at)
              .slice(0, 50)
              .map(([token, v]) => ({ token, ...v })),
          };
        }
        if (sql.startsWith("SELECT ip, created_at FROM blocked_ips")) {
          return { results: [...db.blockedIps.entries()].map(([ip, created_at]) => ({ ip, created_at })).sort((x, y) => y.created_at - x.created_at) };
        }
        const inRange = db.pageviews.filter((r) => r.ts >= stmt._args[0]);
        const group = (key, filter = () => true) => {
          const counts = new Map();
          for (const r of inRange) if (filter(r)) counts.set(r[key], (counts.get(r[key]) || 0) + 1);
          return [...counts.entries()].map(([k, n]) => ({ [key]: k, n })).sort((x, y) => y.n - x.n || String(x[key]).localeCompare(String(y[key])));
        };
        if (sql.startsWith("SELECT slug, title, blurb, tags, url, sort_order, visible, updated_at FROM projects ORDER BY")) {
          return {
            results: [...db.projects.values()].sort((x, y) => x.sort_order - y.sort_order || x.slug.localeCompare(y.slug)),
          };
        }
        if (sql.startsWith("SELECT slug, title, blurb")) {
          return {
            results: [...db.projects.values()]
              .filter((r) => r.visible === 1)
              .sort((x, y) => x.sort_order - y.sort_order || x.slug.localeCompare(y.slug)),
          };
        }
        if (sql.startsWith("SELECT slug, title, excerpt, date, status, created_at, updated_at, tags FROM posts ORDER BY")) {
          return {
            results: [...db.posts.values()].sort((x, y) => y.date.localeCompare(x.date) || x.slug.localeCompare(y.slug)),
          };
        }
        if (sql.startsWith("SELECT slug, title, excerpt, date, body, tags FROM posts")) {
          return {
            results: [...db.posts.values()]
              .filter((r) => r.status === "published")
              .sort((x, y) => y.date.localeCompare(x.date) || x.slug.localeCompare(y.slug)),
          };
        }
        if (sql.startsWith("SELECT slug, title, excerpt, date, tags FROM posts")) {
          return {
            results: [...db.posts.values()]
              .filter((r) => r.status === "published")
              .map(({ slug, title, excerpt, date, tags }) => ({ slug, title, excerpt, date, tags }))
              .sort((x, y) => y.date.localeCompare(x.date) || x.slug.localeCompare(y.slug)),
          };
        }
        if (sql.startsWith("SELECT slug, title, date FROM posts")) {
          return {
            results: [...db.posts.values()]
              .filter((r) => r.status === "published")
              .map(({ slug, title, date }) => ({ slug, title, date }))
              .sort((x, y) => y.date.localeCompare(x.date) || x.slug.localeCompare(y.slug)),
          };
        }
        if (sql.startsWith("SELECT slug, date FROM posts")) {
          return {
            results: [...db.posts.values()]
              .filter((r) => r.status === "published")
              .map(({ slug, date }) => ({ slug, date }))
              .sort((x, y) => y.date.localeCompare(x.date) || x.slug.localeCompare(y.slug)),
          };
        }
        if (sql.startsWith("SELECT date(ts")) {
          const byDay = new Map();
          for (const r of inRange) {
            const d = new Date(r.ts).toISOString().slice(0, 10);
            byDay.set(d, (byDay.get(d) || 0) + 1);
          }
          return { results: [...byDay.entries()].map(([d, n]) => ({ d, n })).sort((x, y) => x.d.localeCompare(y.d)) };
        }
        if (sql.startsWith("SELECT strftime(")) {
          const byHour = new Map();
          for (const r of inRange) {
            const iso = new Date(r.ts).toISOString();
            const d = `${iso.slice(0, 10)} ${iso.slice(11, 13)}:00`;
            byHour.set(d, (byHour.get(d) || 0) + 1);
          }
          return { results: [...byHour.entries()].map(([d, n]) => ({ d, n })).sort((x, y) => x.d.localeCompare(y.d)) };
        }
        if (sql.startsWith("SELECT path, COUNT")) return { results: group("path").slice(0, 8) };
        if (sql.startsWith("SELECT referrer, COUNT")) return { results: group("referrer").slice(0, 6) };
        if (sql.startsWith("SELECT country, COUNT")) return { results: group("country", (r) => r.country !== "-").slice(0, 6) };
        return { results: [] };
      },
    };
    return stmt;
  }
}

const HOME_HTML = '<!doctype html><head><link rel="stylesheet" href="/css/styles.css" /></head><body><script src="/js/main.js" defer></script><div class="card-grid"><!--PROJECTS--></div><div class="tag-filter-slot"><!--TAGFILTER--></div><ul class="post-list"><!--POSTS--></ul><p>home</p></body>';
const NOT_FOUND_HTML = '<!doctype html><head></head><body><p>404</p></body>';
const PRIVACY_HTML = '<!doctype html><head><link rel="stylesheet" href="/css/styles.css" /><script src="/js/main.js" defer></script></head><body><h1>Privacy</h1><p>legitimate interests</p></body>';

function fakeAssets() {
  return {
    async fetch(req) {
      const path = new URL(req.url).pathname;
      if (path === "/") return new Response(HOME_HTML, { headers: { "content-type": "text/html; charset=utf-8" } });
      if (path === "/css/styles.css") return new Response("body{}", { headers: { "content-type": "text/css" } });
      if (path === "/privacy") return new Response(PRIVACY_HTML, { headers: { "content-type": "text/html; charset=utf-8" } });
      if (path === "/sitemap.xml") return new Response("<urlset/>", { headers: { "content-type": "application/xml" } });
      return new Response(NOT_FOUND_HTML, { status: 404, headers: { "content-type": "text/html; charset=utf-8" } });
    },
  };
}

class FakeR2 {
  constructor() { this.store = new Map(); } // key -> { body, contentType, customMetadata }
  async put(key, value, opts) {
    this.store.set(key, { body: value instanceof ArrayBuffer ? value : await value.arrayBuffer(), contentType: opts?.httpMetadata?.contentType, customMetadata: opts?.customMetadata });
    return {};
  }
  async get(key) {
    const o = this.store.get(key);
    return o ? { body: o.body, httpMetadata: { contentType: o.contentType }, customMetadata: o.customMetadata } : null;
  }
  async head(key) {
    const o = this.store.get(key);
    return o ? { customMetadata: o.customMetadata, httpMetadata: { contentType: o.contentType } } : null;
  }
}

function makeEnv() {
  const db = new RouterDB();
  const images = new FakeR2();
  return { env: { DB: db, IMAGES: images, ASSETS: fakeAssets(), ...envFromAuth(makeAuth("router-password")) }, db, images };
}

const call = (env, path, init = {}) => worker.fetch(new Request(`https://skyjrat.com${path}`, init), env);
const cspNonce = (res) => {
  const csp = res.headers.get("content-security-policy") || "";
  const m = csp.match(/nonce-([^']+)/);
  return m ? m[1] : null;
};
const nonceCount = (body, nonce) => body.split(`nonce="${nonce}"`).length - 1;
const postJson = (path, data, headers = {}) =>
  ({ method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(data) });

test("GET / stamps inline scripts with the CSP nonce and leaves src scripts alone", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/");
  assert.equal(res.status, 200);
  const nonce = cspNonce(res);
  assert.ok(nonce, "CSP carries a nonce");
  assert.doesNotMatch(res.headers.get("content-security-policy"), /unsafe-inline/);
  const body = await res.text();
  assert.equal(nonceCount(body, nonce), 2); // injected theme + pixel
  assert.match(body, /<script id="theme-init" nonce="[^"]+">/);
  assert.match(body, /<script id="track-pixel" nonce="[^"]+">/);
  assert.match(body, /localStorage\.getItem\("theme"\)/);
  assert.match(body, /fetch\("\/track"/);
  assert.match(body, /<script src="\/js\/main\.js\?v=dev" defer><\/script>/);
});

test("rendered pages stamp asset URLs with ?v= and versioned assets are immutable", async () => {
  const { env } = makeEnv();
  // No ASSET_VERSION in the test env, so the "dev" fallback applies.
  const home = await (await call(env, "/")).text();
  assert.match(home, /href="\/css\/styles\.css\?v=dev"/);
  assert.match(home, /src="\/js\/main\.js\?v=dev"/);
  const post = await (await call(env, "/posts/hello")).text();
  assert.match(post, /href="\/css\/styles\.css\?v=dev"/);
  // (The fake 404 fixture has no asset links; the real 404.html is
  // versioned through the same static-HTML branch as the home page.)
  const login = await (await call(env, "/admin/login")).text();
  assert.match(login, /href="\/css\/styles\.css\?v=dev"/);
  const versioned = await call(env, "/css/styles.css?v=abc123");
  assert.equal(versioned.headers.get("cache-control"), "public, max-age=31536000, immutable");
  const plain = await call(env, "/css/styles.css");
  assert.notEqual(plain.headers.get("cache-control"), "public, max-age=31536000, immutable");
});

test("login and traffic pages stamp asset URLs with ASSET_VERSION, not the dev fallback", async () => {
  const { env } = makeEnv();
  env.ASSET_VERSION = "deadbeef";
  const login = await (await call(env, "/admin/login")).text();
  assert.match(login, /href="\/css\/styles\.css\?v=deadbeef"/);
  assert.doesNotMatch(login, /styles\.css\?v=dev/);
  const cookie = await loginAs(env);
  const traffic = await (await call(env, "/admin/traffic", { headers: { cookie } })).text();
  assert.match(traffic, /href="\/css\/styles\.css\?v=deadbeef"/);
  assert.doesNotMatch(traffic, /styles\.css\?v=dev/);
});

test("home page renders $& and $$ literally in content instead of as replacement patterns", async () => {
  const { env, db } = makeEnv();
  await call(env, "/"); // seed
  db.projects.set("dollar", { slug: "dollar", title: "Dollar $& Post", blurb: "Costs $& and $$ more.", tags: "", url: "https://example.com", sort_order: 1, visible: 1, updated_at: 0 });
  const home = await (await call(env, "/")).text();
  assert.match(home, /Dollar \$&amp; Post/);
  assert.match(home, /Costs \$&amp; and \$\$ more\./);
  assert.doesNotMatch(home, /<!--PROJECTS-->/);
});

test("post slug rename that loses a PK race re-renders the form instead of 500ing", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  const created = await call(env, "/admin/posts", postForm({
    title: "Race Post", slug: "", date: "2026-12-20", excerpt: "", body: "Body.", status: "draft",
  }, cookie));
  assert.equal(created.status, 303);
  // Simulate D1 rejecting the UPDATE (another request took the slug first).
  const origPrepare = db.prepare.bind(db);
  let armed = true;
  db.prepare = (sql) => {
    if (armed && sql.startsWith("UPDATE posts SET slug")) {
      armed = false;
      throw new Error("UNIQUE constraint failed: posts.slug");
    }
    return origPrepare(sql);
  };
  const renamed = await call(env, "/admin/posts/race-post", postForm({
    title: "Race Post", slug: "raced-slug", date: "2026-12-20", excerpt: "", body: "Body.", status: "draft",
  }, cookie));
  assert.equal(renamed.status, 200);
  assert.match(await renamed.text(), /already exists/);
  assert.equal(db.posts.has("race-post"), true);
  assert.equal(db.posts.has("raced-slug"), false);
});

test("non-HTML assets pass through with security headers", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/css/styles.css");
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "body{}");
  assert.ok(cspNonce(res));
});

test("unknown paths serve the 404 page stamped, with status preserved", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/definitely-not-here");
  assert.equal(res.status, 404);
  const body = await res.text();
  assert.equal(nonceCount(body, cspNonce(res)), 2);
  assert.match(body, /id="theme-init"/);
  assert.match(body, /id="track-pixel"/);
});

test("public assets reject non-GET/HEAD methods", async () => {
  const { env } = makeEnv();
  assert.equal((await call(env, "/", { method: "PUT" })).status, 405);
  assert.equal((await call(env, "/css/styles.css", { method: "DELETE" })).status, 405);
  assert.equal((await call(env, "/track", { method: "GET" })).status, 405);
});

test("www and legacy /hub redirect to the apex / admin", async () => {
  const { env } = makeEnv();
  const www = await worker.fetch(new Request("https://www.skyjrat.com/posts/hello?x=1"), env);
  assert.equal(www.status, 301);
  assert.equal(www.headers.get("location"), "https://skyjrat.com/posts/hello?x=1");
  const hub = await call(env, "/hub/login");
  assert.equal(hub.status, 301);
  assert.equal(hub.headers.get("location"), "https://skyjrat.com/admin/login");
});

test("unauthenticated /admin redirects to login; HEAD login is 200", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/admin");
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "https://skyjrat.com/admin/login");
  assert.equal((await call(env, "/admin/login", { method: "HEAD" })).status, 200);
  const login = await call(env, "/admin/login");
  assert.equal(login.status, 200);
  assert.equal(nonceCount(await login.text(), cspNonce(login)), 2); // head theme + form script
});

test("login flow issues a hashed session; dashboard renders; logout revokes", async () => {
  const { env, db } = makeEnv();
  const now = Date.now();
  db.pageviews.push(
    { path: "/", ts: now, country: "GB", referrer: "github" },
    { path: "/posts/hello", ts: now, country: "US", referrer: "direct" },
    { path: "/", ts: now, country: "GB", referrer: "github" },
  );
  assert.equal((await call(env, "/admin/login", postJson("/admin/login", { password: "wrong" }))).status, 401);
  const login = await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }));
  assert.equal(login.status, 302);
  const setCookie = login.headers.get("set-cookie") || "";
  assert.match(setCookie, /^sid=[A-Za-z0-9_-]+; Path=\/; HttpOnly; Secure; SameSite=Strict/);
  const raw = setCookie.split(";")[0].slice(4);
  assert.equal(db.sessions.has(raw), false, "raw token must never be stored");
  assert.equal(db.sessions.has(await hashToken(raw)), true);

  const hub = await call(env, "/admin", { headers: { cookie: `sid=${raw}` } });
  assert.equal(hub.status, 200);
  const hubBody = await hub.text();
  assert.match(hubBody, /href="\/admin\/traffic"/);
  assert.match(hubBody, /href="\/admin\/projects"/);
  assert.match(hubBody, /href="\/admin\/posts"/);
  assert.doesNotMatch(hubBody, /views · 28 days/);

  const dash = await call(env, "/admin/traffic", { headers: { cookie: `sid=${raw}` } });
  assert.equal(dash.status, 200);
  const body = await dash.text();
  assert.match(body, /views · 28 days/);
  assert.match(body, /data-height="/);
  assert.doesNotMatch(body, / style="/);
  // theme-init + chart script + theme-toggle script
  assert.equal(nonceCount(body, cspNonce(dash)), 3);
  // Regression: the traffic page once shipped the toggle button with no
  // click handler (adminShell had it, adminPage didn't).
  assert.match(body, /getElementById\("theme-toggle"\)/);
  assert.match(body, /t\.addEventListener\("click"/);

  const ranged = await call(env, "/admin/traffic?range=7", { headers: { cookie: `sid=${raw}` } });
  assert.match(await ranged.text(), /views · 7 days/);

  // 24-hour view: hourly buckets, visible bar values, peak/average line.
  const hourlyPage = await (await call(env, "/admin/traffic?range=1", { headers: { cookie: `sid=${raw}` } })).text();
  assert.match(hourlyPage, /views · 24 hours/);
  assert.match(hourlyPage, /chart values/);
  assert.match(hourlyPage, /data-value="3"/); // all 3 seeded views are in the current hour
  assert.match(hourlyPage, /peak 3 views/);
  assert.match(hourlyPage, /hourly views · 24 hours/);

  const legacy = await call(env, "/admin?range=7", { headers: { cookie: `sid=${raw}` } });
  assert.equal(legacy.status, 302);
  assert.match(legacy.headers.get("location"), /\/admin\/traffic\?range=7$/);

  const out = await call(env, "/admin/logout", { method: "POST", headers: { cookie: `sid=${raw}` } });
  assert.equal(out.status, 302);
  assert.equal(db.sessions.size, 0);
  assert.equal((await call(env, "/admin", { headers: { cookie: `sid=${raw}` } })).status, 302);
});

test("/track records bucketed referrers and sanitises spoofed paths", async () => {
  const { env, db } = makeEnv();
  assert.equal((await call(env, "/track", postJson("/track", { p: "/posts/hello", r: "https://www.github.com/x" }))).status, 204);
  assert.equal((await call(env, "/track", postJson("/track", { p: "https://evil.example/x", r: "" }))).status, 204);
  assert.deepEqual(
    db.pageviews.map((r) => [r.path, r.referrer, r.country]),
    [["/posts/hello", "github", "-"], ["/", "direct", "-"]],
  );
});

test("normalizeTrackPath only records home and /posts/<slug>", () => {
  assert.equal(normalizeTrackPath("/"), "/");
  assert.equal(normalizeTrackPath("/posts/hello"), "/posts/hello");
  assert.equal(normalizeTrackPath("/posts/hello.html"), "/posts/hello"); // clean-URL form
  assert.equal(normalizeTrackPath("/posts/My-Post-2"), "/posts/My-Post-2");
  assert.equal(normalizeTrackPath("/posts/my_post"), "/posts/my_post");
  assert.equal(normalizeTrackPath("/posts/_leading"), "/404");
  assert.equal(normalizeTrackPath("/admin"), "/404"); // spoofed admin traffic
  assert.equal(normalizeTrackPath("/css/styles.css"), "/404");
  assert.equal(normalizeTrackPath("/no-such-page"), "/404");
  assert.equal(normalizeTrackPath("/posts/"), "/404");
  assert.equal(normalizeTrackPath("/posts/a/b"), "/404");
  assert.equal(normalizeTrackPath("//evil.example"), "/404");
  assert.equal(normalizeTrackPath("https://evil.example/x"), "/");
  assert.equal(normalizeTrackPath(""), "/");
  assert.equal(normalizeTrackPath(undefined), "/");
  assert.equal(normalizeTrackPath("/posts/" + "a".repeat(300)), "/");
});

test("inBurst only trips above the global threshold", () => {
  // Threshold is 2000 (TRACK_BURST_THRESHOLD in worker.js) — kept as a
  // literal here because workerd only allows function named exports.
  assert.equal(inBurst(0), false);
  assert.equal(inBurst(2000), false);
  assert.equal(inBurst(2001), true);
});

test("/track collapses non-page paths to /404 and normalises .html", async () => {
  const { env, db } = makeEnv();
  await call(env, "/track", postJson("/track", { p: "/admin", r: "" }));
  await call(env, "/track", postJson("/track", { p: "/posts/hello.html", r: "" }));
  await call(env, "/track", postJson("/track", { p: "/definitely-fabricated", r: "" }));
  assert.deepEqual(db.pageviews.map((r) => r.path), ["/404", "/posts/hello", "/404"]);
});

test("/track samples (does not record everything) during a burst", async () => {
  const { env, db } = makeEnv();
  const now = Date.now();
  for (let i = 0; i <= 2000; i++) { // seed just past the burst threshold
    db.pageviews.push({ path: "/", ts: now, country: "-", referrer: "direct" });
  }
  const before = db.pageviews.length;
  for (let i = 0; i < 30; i++) {
    assert.equal((await call(env, "/track", postJson("/track", { p: "/", r: "" }))).status, 204);
  }
  const recorded = db.pageviews.length - before;
  // 10% sampling: expect ~3; >8 would mean the valve is not shedding.
  assert.ok(recorded <= 8, `expected burst sampling to shed most hits, recorded ${recorded}/30`);
});

test("dashboard chart is decorative with a visually-hidden data table", async () => {
  const { env, db } = makeEnv();
  db.pageviews.push({ path: "/", ts: Date.now(), country: "GB", referrer: "direct" });
  const login = await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }));
  const raw = (login.headers.get("set-cookie") || "").split(";")[0].slice(4);
  const dash = await call(env, "/admin/traffic", { headers: { cookie: `sid=${raw}` } });
  const body = await dash.text();
  assert.match(body, /<div class="chart values" aria-hidden="true">/);
  assert.match(body, /data-value="1"/); // visible per-bar value, not hover-only
  assert.match(body, /class="chart-axis"/);
  assert.match(body, /peak 1 view · \d{2} \w{3} · average 0\.0 views\/day/);
  assert.match(body, /<table class="visually-hidden"><caption>Daily views by day \(UTC\)<\/caption>/);
  assert.match(body, /<th scope="row">\d{4}-\d{2}-\d{2}<\/th><td>1<\/td>/);
});

test("injectStaticSnippets injects theme before </head> and pixel before </body>", () => {
  const bare = "<!doctype html><head><title>x</title></head><body><p>hi</p></body>";
  const out = injectStaticSnippets(bare, "NONCE");
  assert.ok(out.indexOf('id="theme-init"') < out.indexOf("</head>"), "theme script is in <head>");
  assert.ok(out.indexOf('id="track-pixel"') < out.indexOf("</body>"), "pixel is before </body>");
  assert.match(out, /<script id="theme-init" nonce="NONCE">/);
  assert.match(out, /<script id="track-pixel" nonce="NONCE">/);
  assert.match(out, /matchMedia\("\(prefers-color-scheme: dark\)"\)/);
  assert.match(out, /fetch\("\/track", \{\s*method: "POST"/);
});

test("injectStaticSnippets is idempotent and leaves anchor-less documents alone", () => {
  const once = injectStaticSnippets("<head></head><body></body>", "N1");
  const twice = injectStaticSnippets(once, "N2");
  assert.equal(twice, once, "second pass must not duplicate snippets");
  assert.equal(injectStaticSnippets("<p>no head or body</p>", "N"), "<p>no head or body</p>");
});

test("validateContact trims valid input and rejects bad fields", () => {
  const good = validateContact({ name: "  Ada ", email: " ada@example.com ", message: " hi " });
  assert.deepEqual(good, { ok: true, name: "Ada", email: "ada@example.com", message: "hi" });
  assert.equal(validateContact({ name: "", email: "a@b.co", message: "x" }).ok, false);
  assert.equal(validateContact({ name: "Ada", email: "not-an-email", message: "x" }).ok, false);
  assert.equal(validateContact({ name: "Ada", email: "a@b.co", message: "" }).ok, false);
  assert.equal(validateContact({ name: "Ada", email: "a@b.co", message: "x".repeat(4001) }).ok, false);
  assert.equal(validateContact(null).ok, false);
  assert.equal(validateContact({ name: "Ada\r\nBcc: evil@x.com", email: "a@b.co", message: "x" }).ok, false, "CR/LF in name is rejected");
  assert.equal(validateContact({ name: "Ada", email: "a@b.co\r\nBcc: evil@x.com", message: "x" }).ok, false, "embedded CR/LF in email is rejected");
  // Every bad field is reported, not just the first, so the form can
  // show a message under each input.
  const allBad = validateContact({ name: "", email: "nope", message: "" });
  assert.equal(allBad.ok, false);
  assert.deepEqual(Object.keys(allBad.errors).sort(), ["email", "message", "name"]);
  assert.equal(validateContact({ name: "Ada", email: "nope", message: "x" }).errors.email, "please enter a valid email address");
  assert.deepEqual(validateContact(null).errors, {});
});

// --- /contact ---

function makeContactEnv({ withBinding = true, withTo = true, failSend = false } = {}) {
  const db = new RouterDB();
  const sent = [];
  const env = {
    DB: db,
    ASSETS: fakeAssets(),
    ...envFromAuth(makeAuth("contact-password")),
    EMAIL_TO: withTo ? "owner@example.com" : undefined,
  };
  if (withBinding) {
    env.EMAIL = {
      async send(message) {
        if (failSend) throw new Error("simulated send failure");
        sent.push(message);
        return { messageId: "test-1" };
      },
    };
  }
  return { env, db, sent };
}

const contactPost = (data, ip = "203.0.113.7") =>
  postJson("/contact", data, { "CF-Connecting-IP": ip });

test("POST /contact sends via the binding with the right from/to/replyTo", async () => {
  const { env, db, sent } = makeContactEnv();
  const res = await call(env, "/contact", contactPost({ name: "Ada", email: "ada@example.com", message: "hello there" }));
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to, "owner@example.com");
  assert.deepEqual(sent[0].from, { email: "admin@skyjrat.com", name: "skyjrat contact form" });
  assert.deepEqual(sent[0].replyTo, { email: "ada@example.com", name: "Ada" });
  assert.equal(sent[0].subject, "Contact form: Ada");
  assert.match(sent[0].text, /Email: ada@example\.com/);
  assert.match(sent[0].text, /hello there/);
  assert.equal(db.contactAttempts.length, 1, "attempt is recorded");
});

test("POST /contact honeypot pretends success and sends nothing", async () => {
  const { env, sent } = makeContactEnv();
  const res = await call(env, "/contact", contactPost({ name: "Bot", email: "bot@spam.example", message: "buy stuff", website: "http://spam.example" }));
  assert.equal(res.status, 200);
  assert.equal(sent.length, 0);
});

test("POST /contact validates input and rejects non-POST", async () => {
  const { env, sent } = makeContactEnv();
  assert.equal((await call(env, "/contact", contactPost({ name: "Ada", email: "nope", message: "x" }))).status, 400);
  assert.equal((await call(env, "/contact", contactPost({ name: "Ada", email: "a@b.co", message: "" }))).status, 400);
  assert.equal((await call(env, "/contact", { method: "GET" })).status, 405);
  assert.equal(sent.length, 0);
});

test("POST /contact reports per-field errors and records no attempt for invalid input", async () => {
  const { env, db, sent } = makeContactEnv();
  const res = await call(env, "/contact", contactPost({ name: "", email: "nope", message: "" }));
  assert.equal(res.status, 400);
  const data = await res.json();
  assert.deepEqual(Object.keys(data.errors).sort(), ["email", "message", "name"]);
  assert.equal(data.error, "please enter your name", "top-level error stays the first field");
  assert.equal(sent.length, 0);
  assert.equal(db.contactAttempts.length, 0, "invalid input does not consume rate-limit allowance");
});

test("POST /contact fails closed when binding or EMAIL_TO is missing", async () => {
  const noBinding = makeContactEnv({ withBinding: false });
  assert.equal((await call(noBinding.env, "/contact", contactPost({ name: "Ada", email: "a@b.co", message: "x" }))).status, 503);
  const noTo = makeContactEnv({ withTo: false });
  assert.equal((await call(noTo.env, "/contact", contactPost({ name: "Ada", email: "a@b.co", message: "x" }))).status, 503);
});

test("POST /contact rate-limits after 3 attempts per IP per hour", async () => {
  const { env, sent } = makeContactEnv();
  for (let i = 0; i < 3; i++) {
    assert.equal((await call(env, "/contact", contactPost({ name: "Ada", email: "a@b.co", message: "x" }))).status, 200);
  }
  assert.equal((await call(env, "/contact", contactPost({ name: "Ada", email: "a@b.co", message: "x" }))).status, 429);
  assert.equal(sent.length, 3);
  // A different IP is unaffected.
  assert.equal((await call(env, "/contact", contactPost({ name: "Ada", email: "a@b.co", message: "x" }, "198.51.100.9"))).status, 200);
});

test("POST /contact rejects oversized bodies with 413 before parsing or recording", async () => {
  const { env, db, sent } = makeContactEnv();
  const res = await call(env, "/contact", contactPost({ name: "Ada", email: "a@b.co", message: "x".repeat(9000) }));
  assert.equal(res.status, 413);
  assert.equal(sent.length, 0);
  assert.equal(db.contactAttempts.length, 0);
});

test("POST /admin/login treats an oversized body as a failed attempt, not a 500", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/admin/login", postJson("/admin/login", { password: "x".repeat(5000) }));
  assert.equal(res.status, 401);
});

test("anonymous /admin requests do not seed; authenticated visits do", async () => {
  const { env, db } = makeEnv();
  assert.equal((await call(env, "/admin/traffic")).status, 302);
  assert.equal(db.seeded, false);
  assert.equal(db.projects.size, 0);
  const cookie = await loginAs(env);
  assert.equal(db.seeded, false, "login alone must not seed");
  assert.equal((await call(env, "/admin", { headers: { cookie } })).status, 200);
  assert.equal(db.seeded, true);
});

test("POST /contact returns 502 (and still counts the attempt) when sending fails", async () => {
  const { env, db, sent } = makeContactEnv({ failSend: true });
  assert.equal((await call(env, "/contact", contactPost({ name: "Ada", email: "a@b.co", message: "x" }))).status, 502);
  assert.equal(sent.length, 0);
  assert.equal(db.contactAttempts.length, 1);
});

// ---------------------------------------------------------------------------
// Markdown renderer
// ---------------------------------------------------------------------------

test("renderMarkdown handles headings, paragraphs, emphasis and code", () => {
  const html = renderMarkdown("# Hello\n\nSome **bold** and *italic* and `code`.\n\n## Sub\n\nNext para.");
  assert.match(html, /<h2>Hello<\/h2>/);
  assert.match(html, /<p>Some <strong>bold<\/strong> and <em>italic<\/em> and <code>code<\/code>\.<\/p>/);
  assert.match(html, /<h3>Sub<\/h3>/);
});

test("renderMarkdown escapes raw HTML instead of emitting it", () => {
  const html = renderMarkdown("<script>alert(1)</script> & friends");
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt; &amp; friends/);
});

test("renderMarkdown only links to safe URLs", () => {
  const html = renderMarkdown("[ok](https://example.com) [rel](/posts/x) [bad](javascript:alert(1)) [proto](//evil.example) ![img](https://example.com/a.png) ![bad](data:text/html,x)");
  assert.match(html, /<a href="https:\/\/example\.com">ok<\/a>/);
  assert.match(html, /<a href="\/posts\/x">rel<\/a>/);
  assert.doesNotMatch(html, /javascript:/);
  assert.doesNotMatch(html, /href="\/\/evil/);
  assert.match(html, /<img src="https:\/\/example\.com\/a\.png" alt="img" loading="lazy" decoding="async" \/>/);
  assert.doesNotMatch(html, /data:text/);
});

test("renderMarkdown handles fenced code, lists, quotes, rules and tables", () => {
  const html = renderMarkdown("```js\nconst x = 1 < 2;\n```\n\n- one\n- two\n\n1. first\n2. second\n\n> quoted words\n\n---\n\n| A | B |\n|---|---|\n| 1 | 2 |");
  assert.match(html, /<pre><code class="language-js">const x = 1 &lt; 2;<\/code><\/pre>/);
  assert.match(html, /<ul><li>one<\/li><li>two<\/li><\/ul>/);
  assert.match(html, /<ol><li>first<\/li><li>second<\/li><\/ol>/);
  assert.match(html, /<blockquote><p>quoted words<\/p><\/blockquote>/);
  assert.match(html, /<hr \/>/);
  assert.match(html, /<table><thead><tr><th>A<\/th><th>B<\/th><\/tr><\/thead><tbody><tr><td>1<\/td><td>2<\/td><\/tr><\/tbody><\/table>/);
});

test("renderMarkdown protects code spans from emphasis transforms", () => {
  assert.match(renderMarkdown("Use `**not bold**` here"), /<code>\*\*not bold\*\*<\/code>/);
  assert.doesNotMatch(renderMarkdown("Use `**not bold**` here"), /<strong>/);
});

test("renderMarkdown handles unclosed fences, seven hashes, empty bodies and unsafe images", () => {
  // An unclosed fence swallows the rest of the body instead of breaking.
  assert.match(renderMarkdown("```js\nconst x = 1;\nno closing fence"), /<pre><code class="language-js">const x = 1;\nno closing fence<\/code><\/pre>/);
  assert.equal(renderMarkdown(""), "");
  assert.equal(renderMarkdown("   \n  \n"), "");
  // Seven hashes is not a heading in this subset — it stays a paragraph.
  assert.match(renderMarkdown("####### too many"), /<p>####### too many<\/p>/);
  // Unsafe image URLs drop to the alt text (trailing paren stays as text).
  assert.equal(renderMarkdown("![pic](javascript:alert(1))"), "<p>pic)</p>");
  assert.doesNotMatch(renderMarkdown("![pic](javascript:alert(1))"), /<img/);
});

test("renderMarkdown strips NUL bytes so they cannot collide with code placeholders", () => {
  // Literal NULs in the source must not be able to trigger the \u0000
  // placeholder restore and inject a <code> element from plain text.
  assert.equal(renderMarkdown("a\u0000b"), "<p>ab</p>");
  const html = renderMarkdown("\u0000 0 \u0000 and `real`");
  assert.doesNotMatch(html, /<code>\u0000/);
  assert.match(html, /<code>real<\/code>/);
});

test("isSafeUrl, readingMinutes and formatPostDate", () => {
  assert.equal(isSafeUrl("https://example.com"), true);
  assert.equal(isSafeUrl("/posts/x"), true);
  assert.equal(isSafeUrl("#top"), true);
  assert.equal(isSafeUrl("javascript:alert(1)"), false);
  assert.equal(isSafeUrl("//evil.example"), false);
  assert.equal(isSafeUrl("/\\evil.example"), false); // backslash = "//" for special schemes
  assert.equal(isSafeUrl("https:\\evil.example"), false);
  assert.equal(isSafeUrl("http://example.com/\\path"), false);
  assert.equal(isSafeUrl("mailto:owner@example.com"), true);
  assert.equal(isSafeUrl("HTTPS://EXAMPLE.COM"), true);
  assert.equal(isSafeUrl("posts/x"), false); // bare relative URLs are not allowlisted
  assert.equal(isSafeUrl("https://example.com/a b"), false); // whitespace/control chars
  assert.equal(isSafeUrl("https://example.com/\u0001x"), false);
  assert.equal(isSafeUrl(""), false);
  assert.equal(isSafeUrl(42), false);
  assert.equal(readingMinutes("one two three"), 1);
  assert.equal(readingMinutes(Array(401).fill("word").join(" ")), 3);
  assert.equal(formatPostDate("2026-12-01"), "1 Dec 2026");
  assert.equal(formatPostDate("not-a-date"), "not-a-date");
});

// ---------------------------------------------------------------------------
// Server-rendered content (home, posts, feed, sitemap)
// ---------------------------------------------------------------------------

test("GET / renders seeded projects and writing list from D1", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/");
  assert.equal(res.status, 200);
  const body = await res.text();
  assert.match(body, /<article class="card reveal"><h3>This site<\/h3>/);
  assert.match(body, /<a class="card-link" href="https:\/\/github\.com\/skyjrat\/personal-site">View project /);
  assert.match(body, /<a class="post reveal" href="\/posts\/hello">/);
  assert.match(body, /1 Dec 2026 · 2 min/);
  assert.match(body, /id="theme-init"/);
  assert.match(body, /id="track-pixel"/);
});

test("GET /posts/hello renders the seeded post with meta and body", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/posts/hello");
  assert.equal(res.status, 200);
  const body = await res.text();
  assert.match(body, /<h1>Hello, and why this site is built by hand<\/h1>/);
  assert.match(body, /<time datetime="2026-12-01">1 Dec 2026<\/time> · 2 min read/);
  assert.match(body, /<pre><code class="language-js">fetch\(&quot;\/track&quot;,/);
  assert.match(body, /<code>github<\/code>/);
  assert.match(body, /<meta property="og:url" content="https:\/\/skyjrat\.com\/posts\/hello" \/>/);
  assert.match(body, /id="theme-init"/);
  assert.match(body, /id="track-pixel"/);
});

test("GET /posts/hello.html 301s to the clean URL; unknown and draft posts 404", async () => {
  const { env, db } = makeEnv();
  const redirect = await call(env, "/posts/hello.html");
  assert.equal(redirect.status, 301);
  assert.equal(redirect.headers.get("location"), "https://skyjrat.com/posts/hello");
  const missing = await call(env, "/posts/nope");
  assert.equal(missing.status, 404);
  assert.match(await missing.text(), /id="theme-init"/);
  db.posts.set("draft-one", { slug: "draft-one", title: "Draft", excerpt: "", date: "2026-12-20", body: "secret", status: "draft", created_at: 0, updated_at: 0 });
  assert.equal((await call(env, "/posts/draft-one")).status, 404);
});

test("prev/next nav renders from published posts, newest first", async () => {
  const { env, db } = makeEnv();
  db.posts.set("older-one", { slug: "older-one", title: "Older Post", excerpt: "", date: "2026-11-01", body: "body", status: "published", created_at: 0, updated_at: 0 });
  db.posts.set("newer-one", { slug: "newer-one", title: "Newer Post", excerpt: "", date: "2027-01-05", body: "body", status: "published", created_at: 0, updated_at: 0 });
  const body = await (await call(env, "/posts/hello")).text();
  assert.match(body, /class="post-nav-link" href="\/posts\/newer-one"[^>]*>\s*<span class="post-nav-label">← Newer<\/span>/);
  assert.match(body, /class="post-nav-link next" href="\/posts\/older-one"/);
});

test("GET /feed.xml and /sitemap.xml are generated from published posts", async () => {
  const { env } = makeEnv();
  const feed = await call(env, "/feed.xml");
  assert.equal(feed.status, 200);
  assert.match(feed.headers.get("content-type"), /application\/rss\+xml/);
  const feedBody = await feed.text();
  assert.match(feedBody, /<title>Hello, and why this site is built by hand<\/title>/);
  assert.match(feedBody, /<pubDate>Tue, 01 Dec 2026 12:00:00 \+0000<\/pubDate>/);
  const sitemap = await call(env, "/sitemap.xml");
  assert.equal(sitemap.status, 200);
  assert.match(sitemap.headers.get("content-type"), /application\/xml/);
  const mapBody = await sitemap.text();
  assert.match(mapBody, /<loc>https:\/\/skyjrat\.com\/posts\/hello<\/loc>/);

  // Feed/sitemap are read-only: writes are rejected, HEAD is headers-only.
  assert.equal((await call(env, "/feed.xml", { method: "POST" })).status, 405);
  assert.equal((await call(env, "/sitemap.xml", { method: "POST" })).status, 405);
  assert.equal((await call(env, "/feed.xml", { method: "PUT" })).status, 405);
  const headFeed = await call(env, "/feed.xml", { method: "HEAD" });
  assert.equal(headFeed.status, 200);
  assert.equal(await headFeed.text(), "");
  assert.match(mapBody, /<lastmod>2026-12-01<\/lastmod>/);
});

test("GET / without a database binding fails closed with 503", async () => {
  const env = { ASSETS: fakeAssets() };
  assert.equal((await call(env, "/")).status, 503);
});

// ---------------------------------------------------------------------------
// Projects admin (Phase 2)
// ---------------------------------------------------------------------------

test("slugify and validateProject accept good input and derive slugs", () => {
  assert.equal(slugify("Hello, World! 2026"), "hello-world-2026");
  const ok = validateProject({ title: "My Project", slug: "", blurb: "A thing.", tags: " A , B ", url: "https://example.com/x", sort_order: "2", visible: "on" });
  assert.equal(ok.ok, true);
  assert.equal(ok.value.slug, "my-project");
  assert.equal(ok.value.tags, "A, B");
  assert.equal(ok.value.visible, true);
  const hidden = validateProject({ title: "T", slug: "t", blurb: "B", url: "http://example.com" });
  assert.equal(hidden.ok, true);
  assert.equal(hidden.value.visible, false);
  assert.equal(hidden.value.sort_order, 0);
});

test("validateProject rejects bad slugs, URLs, sort order and empty fields", () => {
  const base = { title: "T", slug: "ok", blurb: "B", url: "https://example.com" };
  assert.equal(validateProject({ ...base, title: "" }).ok, false);
  assert.equal(validateProject({ ...base, slug: "Bad Slug!" }).ok, false);
  assert.equal(validateProject({ ...base, slug: "-leading" }).ok, false);
  assert.equal(validateProject({ ...base, url: "javascript:alert(1)" }).ok, false);
  assert.equal(validateProject({ ...base, url: "//evil.example" }).ok, false);
  assert.equal(validateProject({ ...base, url: "ftp://example.com" }).ok, false);
  assert.equal(validateProject({ ...base, sort_order: "10000" }).ok, false);
  assert.equal(validateProject({ ...base, sort_order: "-1" }).ok, false);
  assert.equal(validateProject({ ...base, blurb: "" }).ok, false);
});

async function loginAs(env) {
  const login = await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }));
  assert.equal(login.status, 302);
  return (login.headers.get("set-cookie") || "").split(";")[0];
}

const postForm = (fields, cookie) => ({
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded", ...(cookie ? { cookie } : {}) },
  body: new URLSearchParams(fields).toString(),
});

test("unauthenticated /admin/projects redirects to login", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/admin/projects");
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /\/admin\/login$/);
});

test("projects CRUD: create, list, edit (slug immutable), duplicate rejected, delete", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);

  const list = await call(env, "/admin/projects", { headers: { cookie } });
  assert.equal(list.status, 200);
  assert.match(await list.text(), /New project/);

  const created = await call(env, "/admin/projects", postForm({
    title: "Second Site", slug: "", blurb: "Another thing.", tags: "Web, D1", url: "https://example.com", sort_order: "1", visible: "on",
  }, cookie));
  assert.equal(created.status, 303);
  assert.match(created.headers.get("location"), /\/admin\/projects$/);
  assert.equal(db.projects.get("second-site").title, "Second Site");
  assert.equal(db.projects.get("second-site").visible, 1);

  const dup = await call(env, "/admin/projects", postForm({
    title: "Again", slug: "second-site", blurb: "Dup.", url: "https://example.com",
  }, cookie));
  assert.equal(dup.status, 200); // re-rendered form, not a redirect
  assert.match(await dup.text(), /already exists/);

  const editPage = await call(env, "/admin/projects/second-site/edit", { headers: { cookie } });
  assert.equal(editPage.status, 200);
  const editHtml = await editPage.text();
  assert.match(editHtml, /value="Second Site"/);
  assert.match(editHtml, /<input type="text" id="project-slug" value="second-site" disabled \/>/);

  const updated = await call(env, "/admin/projects/second-site", postForm({
    title: "Second Site Renamed", slug: "ignored-new-slug", blurb: "Updated blurb.", tags: "", url: "https://example.org", sort_order: "5",
  }, cookie));
  assert.equal(updated.status, 303);
  assert.equal(db.projects.get("second-site").title, "Second Site Renamed");
  assert.equal(db.projects.get("second-site").visible, 0);
  assert.equal(db.projects.has("ignored-new-slug"), false);

  const deleted = await call(env, "/admin/projects/second-site/delete", postForm({}, cookie));
  assert.equal(deleted.status, 303);
  assert.equal(db.projects.has("second-site"), false);
  assert.equal((await call(env, "/admin/projects/second-site/edit", { headers: { cookie } })).status, 404);
});

test("projects create with invalid input re-renders the form with errors and saves nothing", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  const res = await call(env, "/admin/projects", postForm({
    title: "", slug: "BAD SLUG", blurb: "", url: "javascript:alert(1)", sort_order: "x",
  }, cookie));
  assert.equal(res.status, 200);
  assert.match(await res.text(), /class="form-errors"/);
  assert.equal(db.projects.size, 1); // only the seeded "This site" project
});

// ---------------------------------------------------------------------------
// Posts admin (Phase 3)
// ---------------------------------------------------------------------------

test("validatePost accepts good input, derives slugs and defaults to draft", () => {
  const ok = validatePost({ title: "A New Post", slug: "", date: "2026-12-25", excerpt: "Teaser.", body: "# Hi\n\nText.", status: "published" });
  assert.equal(ok.ok, true);
  assert.equal(ok.value.slug, "a-new-post");
  assert.equal(ok.value.status, "published");
  const draft = validatePost({ title: "T", slug: "t", date: "2026-01-31", body: "body" });
  assert.equal(draft.ok, true);
  assert.equal(draft.value.status, "draft");
});

test("validatePost rejects bad dates, empty bodies, bad slugs and oversized fields", () => {
  const base = { title: "T", slug: "ok", date: "2026-12-01", body: "body" };
  assert.equal(validatePost({ ...base, date: "2026-02-30" }).ok, false);
  assert.equal(validatePost({ ...base, date: "01/12/2026" }).ok, false);
  assert.equal(validatePost({ ...base, body: "   " }).ok, false);
  assert.equal(validatePost({ ...base, slug: "Bad Slug" }).ok, false);
  assert.equal(validatePost({ ...base, excerpt: "x".repeat(301) }).ok, false);
  // Real-calendar check: 2026 is not a leap year, 2028 is.
  assert.equal(validatePost({ ...base, date: "2026-02-29" }).ok, false);
  assert.equal(validatePost({ ...base, date: "2028-02-29" }).ok, true);
});

test("formatRfc822 renders noon UTC and falls back for bad dates", () => {
  assert.equal(formatRfc822("2026-12-01"), "Tue, 01 Dec 2026 12:00:00 +0000");
  assert.match(formatRfc822("not-a-date"), /^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} \+0000$/);
});

test("unauthenticated /admin/posts redirects to login", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/admin/posts");
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /\/admin\/login$/);
});

test("posts CRUD: draft stays hidden, publish goes live, published slug locks, delete works", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);

  const created = await call(env, "/admin/posts", postForm({
    title: "My Draft Post", slug: "", date: "2026-12-20", excerpt: "WIP.", body: "Hello **draft** world.", status: "draft",
  }, cookie));
  assert.equal(created.status, 303);
  assert.equal(db.posts.get("my-draft-post").status, "draft");
  // Drafts are invisible publicly.
  assert.equal((await call(env, "/posts/my-draft-post")).status, 404);

  // Rename the slug while still a draft.
  const renamed = await call(env, "/admin/posts/my-draft-post", postForm({
    title: "My Draft Post", slug: "renamed-draft", date: "2026-12-20", excerpt: "WIP.", body: "Hello **draft** world.", status: "draft",
  }, cookie));
  assert.equal(renamed.status, 303);
  assert.equal(db.posts.has("my-draft-post"), false);
  assert.equal(db.posts.get("renamed-draft").status, "draft");

  // Publish it (still a draft at save time, so the slug may change here too —
  // keep it, then prove the lock on the *next* edit).
  const published = await call(env, "/admin/posts/renamed-draft", postForm({
    title: "My Draft Post", slug: "renamed-draft", date: "2026-12-20", excerpt: "WIP.", body: "Hello **draft** world.", status: "published",
  }, cookie));
  assert.equal(published.status, 303);
  assert.equal(db.posts.get("renamed-draft").status, "published");
  const relock = await call(env, "/admin/posts/renamed-draft", postForm({
    title: "My Draft Post", slug: "attempted-rename", date: "2026-12-20", excerpt: "WIP.", body: "Hello **draft** world.", status: "published",
  }, cookie));
  assert.equal(relock.status, 303);
  assert.equal(db.posts.get("renamed-draft").status, "published");
  assert.equal(db.posts.has("attempted-rename"), false);
  const live = await call(env, "/posts/renamed-draft");
  assert.equal(live.status, 200);
  assert.match(await live.text(), /<strong>draft<\/strong>/);

  // Edit page for a published post shows a disabled slug input.
  const editHtml = await (await call(env, "/admin/posts/renamed-draft/edit", { headers: { cookie } })).text();
  assert.match(editHtml, /<input type="text" id="post-slug" value="renamed-draft" disabled \/>/);

  const deleted = await call(env, "/admin/posts/renamed-draft/delete", postForm({}, cookie));
  assert.equal(deleted.status, 303);
  assert.equal(db.posts.has("renamed-draft"), false);
  assert.equal((await call(env, "/posts/renamed-draft")).status, 404);
});

test("posts create with duplicate slug or invalid input re-renders the form and saves nothing", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  const dup = await call(env, "/admin/posts", postForm({
    title: "Hello Again", slug: "hello", date: "2026-12-02", body: "x", status: "published",
  }, cookie));
  assert.equal(dup.status, 200);
  assert.match(await dup.text(), /already exists/);
  assert.equal(db.posts.size, 1); // only the seeded hello post

  const bad = await call(env, "/admin/posts", postForm({
    title: "", slug: "BAD", date: "2026-13-01", body: "",
  }, cookie));
  assert.equal(bad.status, 200);
  assert.match(await bad.text(), /class="form-errors"/);
  assert.equal(db.posts.size, 1);
});

// ---------------------------------------------------------------------------
// Admin hub + draft preview (Phase 4)
// ---------------------------------------------------------------------------

test("admin hub shows section cards with live counts, not the traffic chart", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  db.posts.set("draft-x", { slug: "draft-x", title: "Draft X", excerpt: "", date: "2026-12-21", body: "x", status: "draft", created_at: 0, updated_at: 0 });
  const res = await call(env, "/admin", { headers: { cookie } });
  assert.equal(res.status, 200);
  const body = await res.text();
  assert.match(body, /Traffic/);
  assert.match(body, /Projects/);
  assert.match(body, /Writing/);
  assert.match(body, /1 published, 1 drafts/);
  assert.doesNotMatch(body, /data-height="/);
  assert.doesNotMatch(body, /views · 28 days/); // the traffic chart itself, not a hub card label
});

test("draft preview renders behind the session gate and stays hidden publicly", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  await call(env, "/admin/posts", postForm({
    title: "Preview Draft", slug: "preview-draft", date: "2026-12-22", excerpt: "P.", body: "## Head\n\n**bold** words.", status: "draft",
  }, cookie));
  assert.equal((await call(env, "/admin/posts/preview-draft/preview")).status, 302); // unauthenticated
  const res = await call(env, "/admin/posts/preview-draft/preview", { headers: { cookie } });
  assert.equal(res.status, 200);
  const body = await res.text();
  assert.match(body, /class="preview-banner"/);
  assert.match(body, /<h3>Head<\/h3>/);
  assert.match(body, /<strong>bold<\/strong>/);
  assert.match(body, /noindex, nofollow/);
  assert.doesNotMatch(body, /id="track-pixel"/); // previews must not pollute /404 analytics
  assert.equal((await call(env, "/posts/preview-draft")).status, 404);
  assert.equal((await call(env, "/admin/posts/nope/preview", { headers: { cookie } })).status, 404);
});

test("POST preview renders unsaved input without saving anything", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  const res = await call(env, "/admin/posts", postForm({
    title: "Unsaved Preview", slug: "unsaved", date: "2026-12-22", excerpt: "", body: "Preview *me*.",
    status: "draft", action: "preview",
  }, cookie));
  assert.equal(res.status, 200);
  assert.match(await res.text(), /<em>me<\/em>/);
  assert.equal(db.posts.has("unsaved"), false);

  const bad = await call(env, "/admin/posts", postForm({
    title: "", slug: "unsaved", date: "2026-12-22", body: "", status: "draft", action: "preview",
  }, cookie));
  assert.equal(bad.status, 200);
  assert.match(await bad.text(), /class="form-errors"/);
});

test("the shared markdown.js asset renders the same subset as the Worker export", () => {
  assert.match(renderMarkdownAsset("# Hi\n\n**bold** and `code`."), /<h2>Hi<\/h2>/);
  assert.match(renderMarkdownAsset("# Hi\n\n**bold** and `code`."), /<strong>bold<\/strong> and <code>code<\/code>/);
  assert.doesNotMatch(renderMarkdownAsset("<script>alert(1)</script>"), /<script>/);
  assert.doesNotMatch(renderMarkdownAsset("[bad](javascript:alert(1))"), /javascript:/);
});

test("post forms carry the live preview box wired to the shared renderer", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  for (const path of ["/admin/posts/new", "/admin/posts/hello/edit"]) {
    const res = await call(env, path, { headers: { cookie } });
    assert.equal(res.status, 200, path);
    const body = await res.text();
    assert.match(body, /id="live-preview"/, path);
    assert.match(body, /id="post-body"/, path);
    assert.match(body, /type="module" nonce=/, path);
    assert.match(body, /from "\/js\/markdown\.js"/, path);
    assert.match(body, /Live preview/, path);
  }
});

test("live preview script is not mangled by template-literal escaping", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  const body = await (await call(env, "/admin/posts/new", { headers: { cookie } })).text();
  // The browser must receive literal \s in the regex and \" inside the
  // double-quoted JS string — single backslashes here would be eaten
  // by the worker's template literal and break the script.
  assert.ok(body.includes("split(/\\s+/)"), "word-split regex keeps its backslash");
  assert.ok(body.includes('"<p class=\\"post-date\\">"'), "date line quotes are escaped in the script");
});

test("admin chrome labels match their destinations", async () => {
  const { env, db } = makeEnv();
  db.pageviews.push({ path: "/", ts: Date.now(), country: "GB", referrer: "github" });
  const cookie = await loginAs(env);

  // Hub: nav says Hub/Traffic/Projects/Writing and points at the right places.
  const hub = await (await call(env, "/admin", { headers: { cookie } })).text();
  assert.match(hub, />Hub<\/a>/);
  assert.match(hub, /href="\/admin\/traffic"[^>]*>Traffic<\/a>/);
  assert.match(hub, /views · last 12 months/);
  assert.match(hub, /<span class="hub-count">1 /); // one recorded view

  // Traffic page is labelled Traffic, not admin.
  const traffic = await (await call(env, "/admin/traffic", { headers: { cookie } })).text();
  assert.match(traffic, /<title>skyjrat — traffic<\/title>/);
  assert.match(traffic, /<h1 class="hero-h1">Traffic/);
  assert.match(traffic, /pages viewed · 28 days/);

  // List pages point back to the hub, not to "traffic".
  const projects = await (await call(env, "/admin/projects", { headers: { cookie } })).text();
  assert.match(projects, /← admin hub/);
  assert.doesNotMatch(projects, /back to traffic/);
  assert.doesNotMatch(projects, />\/this-site</); // slug is not a public URL
  const posts = await (await call(env, "/admin/posts", { headers: { cookie } })).text();
  assert.match(posts, /← admin hub/);
  assert.match(posts, />\/posts\/hello</); // post slugs ARE public URLs

  // Live preview formats the date like the published page (day month year).
  const form = await (await call(env, "/admin/posts/new", { headers: { cookie } })).text();
  assert.match(form, /function formatPreviewDate/);
  assert.match(form, /\["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"\]/);
});

// ---------------------------------------------------------------------------
// Images (R2)
// ---------------------------------------------------------------------------

test("validateImageUpload accepts the raster types and rejects SVG, empty and oversized files", () => {
  assert.deepEqual(validateImageUpload({ type: "image/png", size: 1024 }), { ok: true, ext: "png", type: "image/png" });
  assert.equal(validateImageUpload({ type: "image/svg+xml", size: 10 }).status, 415);
  assert.equal(validateImageUpload({ type: "image/png", size: 0 }).status, 400);
  assert.equal(validateImageUpload({ type: "image/png", size: 5 * 1024 * 1024 + 1 }).status, 413);
  assert.equal(validateImageUpload(null).status, 400);
});

// Minimal image headers: just enough for parseImageDimensions to read.
function pngHeader(w, h) {
  const b = new Uint8Array(24);
  [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a].forEach((v, i) => (b[i] = v));
  const put32 = (o, v) => { b[o] = v >>> 24; b[o + 1] = v >>> 16; b[o + 2] = v >>> 8; b[o + 3] = v; };
  put32(16, w); put32(20, h);
  return b;
}
function gifHeader(w, h) {
  const b = new Uint8Array(10); const s = "GIF89a";
  for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
  b[6] = w & 0xff; b[7] = w >> 8; b[8] = h & 0xff; b[9] = h >> 8;
  return b;
}
function jpegHeader(w, h) {
  // SOI, an APP0 segment to walk past, then SOF0 with height then width.
  return new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xc0, 0x00, 0x07, 0x08, h >> 8, h & 0xff, w >> 8, w & 0xff]);
}
function webpVp8xHeader(w, h) {
  const b = new Uint8Array(30); const s = "RIFF"; const t = "WEBP";
  for (let i = 0; i < 4; i++) { b[i] = s.charCodeAt(i); b[8 + i] = t.charCodeAt(i); }
  b.set([0x56, 0x50, 0x38, 0x58], 12); // "VP8X"
  const put24 = (o, v) => { b[o] = v & 0xff; b[o + 1] = (v >> 8) & 0xff; b[o + 2] = (v >> 16) & 0xff; };
  put24(24, w - 1); put24(27, h - 1);
  return b;
}
function webpVp8lHeader(w, h) {
  const b = new Uint8Array(25); const s = "RIFF"; const t = "WEBP";
  for (let i = 0; i < 4; i++) { b[i] = s.charCodeAt(i); b[8 + i] = t.charCodeAt(i); }
  b.set([0x56, 0x50, 0x38, 0x4c], 12); // "VP8L"
  b[20] = 0x2f;
  const v = (w - 1) | ((h - 1) << 14);
  b[21] = v & 0xff; b[22] = (v >> 8) & 0xff; b[23] = (v >> 16) & 0xff; b[24] = (v >> 24) & 0xff;
  return b;
}

test("parseImageDimensions reads PNG, GIF, JPEG and WebP headers", () => {
  assert.deepEqual(parseImageDimensions(pngHeader(640, 480), "image/png"), { width: 640, height: 480 });
  assert.deepEqual(parseImageDimensions(gifHeader(320, 200), "image/gif"), { width: 320, height: 200 });
  assert.deepEqual(parseImageDimensions(jpegHeader(800, 600), "image/jpeg"), { width: 800, height: 600 });
  assert.deepEqual(parseImageDimensions(webpVp8xHeader(1024, 768), "image/webp"), { width: 1024, height: 768 });
  assert.deepEqual(parseImageDimensions(webpVp8lHeader(300, 150), "image/webp"), { width: 300, height: 150 });
  // Mismatched type, garbage, and truncated headers all fail closed.
  assert.equal(parseImageDimensions(pngHeader(10, 10), "image/gif"), null);
  assert.equal(parseImageDimensions(new Uint8Array([1, 2, 3, 4]), "image/png"), null);
  assert.equal(parseImageDimensions(new Uint8Array(10), "image/jpeg"), null);
  assert.equal(parseImageDimensions(pngHeader(0, 10), "image/png"), null);
});

test("renderMarkdown emits width/height when dimensions are known, lazy otherwise", () => {
  const dims = new Map([["/images/abc.png", { width: 640, height: 480 }]]);
  assert.match(renderMarkdown("![chart](/images/abc.png)", dims), /<img src="\/images\/abc\.png" alt="chart" width="640" height="480" loading="lazy" decoding="async" \/>/);
  assert.match(renderMarkdown("![x](https://example.com/x.png)"), /<img src="https:\/\/example\.com\/x\.png" alt="x" loading="lazy" decoding="async" \/>/);
  assert.doesNotMatch(renderMarkdown("![chart](/images/abc.png)"), /width=/);
});

test("upload records dimensions and a published post renders them", async () => {
  const { env, images } = makeEnv();
  const cookie = await loginAs(env);
  const res = await uploadImage(env, new File([pngHeader(640, 480)], "pic.png", { type: "image/png" }), cookie);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.width, 640);
  assert.equal(data.height, 480);
  assert.equal(images.store.get(data.url.slice("/images/".length)).customMetadata.width, "640");
  const dims = await imageDimensionsForBody(env, `Intro ![chart](${data.url})`);
  assert.deepEqual(dims.get(data.url), { width: 640, height: 480 });
  await call(env, "/admin/posts", postForm({
    title: "With Sized Image", slug: "with-sized-image", date: "2026-12-22", excerpt: "", body: `Intro.\n\n![chart](${data.url})`, status: "published",
  }, cookie));
  const body = await (await call(env, "/posts/with-sized-image")).text();
  assert.match(body, new RegExp(`<img src="${data.url.replaceAll("/", "\\/")}" alt="chart" width="640" height="480" loading="lazy"`));
});

test("firstPostImage picks the first /images/ image, not external ones", () => {
  assert.equal(firstPostImage("text ![a](/images/abc123.png) more"), "https://skyjrat.com/images/abc123.png");
  assert.equal(firstPostImage("![ext](https://example.com/a.png)"), null);
  assert.equal(firstPostImage("no images"), null);
});

const uploadImage = (env, file, cookie) => {
  const fd = new FormData();
  fd.append("image", file);
  return call(env, "/admin/images", { method: "POST", headers: cookie ? { cookie } : {}, body: fd });
};

test("imageMagicMatches checks signatures against the declared type", () => {
  assert.equal(imageMagicMatches(pngHeader(1, 1), "image/png"), true);
  assert.equal(imageMagicMatches(gifHeader(1, 1), "image/gif"), true);
  assert.equal(imageMagicMatches(jpegHeader(1, 1), "image/jpeg"), true);
  assert.equal(imageMagicMatches(webpVp8xHeader(1, 1), "image/webp"), true);
  assert.equal(imageMagicMatches(pngHeader(1, 1), "image/gif"), false); // declared type lies
  assert.equal(imageMagicMatches(new Uint8Array([1, 2, 3, 4]), "image/png"), false);
  assert.equal(imageMagicMatches(pngHeader(1, 1), "image/svg+xml"), false);
});

test("image upload: gated, validated, stored, and served immutably", async () => {
  const { env, images } = makeEnv();
  const png = new File([pngHeader(640, 480)], "pic.png", { type: "image/png" });

  // Unauthenticated uploads bounce to login.
  assert.equal((await uploadImage(env, png, null)).status, 302);

  const cookie = await loginAs(env);
  assert.equal((await uploadImage(env, new File([new Uint8Array([1])], "x.svg", { type: "image/svg+xml" }), cookie)).status, 415);
  assert.equal((await uploadImage(env, new File([new Uint8Array(5 * 1024 * 1024 + 1)], "big.png", { type: "image/png" }), cookie)).status, 413);
  // Declared type must match the file's magic bytes.
  assert.equal((await uploadImage(env, new File([new Uint8Array([1, 2, 3, 4])], "fake.png", { type: "image/png" }), cookie)).status, 415);
  assert.equal((await uploadImage(env, new File([pngHeader(10, 10)], "mismatch.gif", { type: "image/gif" }), cookie)).status, 415);

  const res = await uploadImage(env, png, cookie);
  assert.equal(res.status, 200);
  const { url } = await res.json();
  assert.match(url, /^\/images\/[A-Za-z0-9_-]+\.png$/);
  assert.equal(images.store.size, 1);

  const served = await call(env, url);
  assert.equal(served.status, 200);
  assert.equal(served.headers.get("content-type"), "image/png");
  assert.match(served.headers.get("cache-control"), /immutable/);
  assert.deepEqual([...new Uint8Array(await served.arrayBuffer())], [...pngHeader(640, 480)]);

  assert.equal((await call(env, "/images/nope.png")).status, 404);
  assert.equal((await call(env, "/images/../secret")).status, 404);
  assert.equal((await call(env, url, { method: "POST" })).status, 405);
});

test("a post's first uploaded image becomes its og:image", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  await call(env, "/admin/posts", postForm({
    title: "With Image", slug: "with-image", date: "2026-12-22", excerpt: "", body: "Intro.\n\n![chart](/images/abc123def456.png)", status: "published",
  }, cookie));
  const body = await (await call(env, "/posts/with-image")).text();
  assert.match(body, /<meta property="og:image" content="https:\/\/skyjrat\.com\/images\/abc123def456\.png" \/>/);
  assert.doesNotMatch(body, /og:image:width/);
});

test("upload insertion keeps \\n as a JS escape in the generated script", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  const body = await (await call(env, "/admin/posts/new", { headers: { cookie } })).text();
  // A raw newline inside the generated string literal would be a
  // SyntaxError in the browser and kill the whole module (preview +
  // upload). The HTML source must contain the two-character escape.
  assert.ok(body.includes('+ "\\n" + snippet + "\\n" +'), "insertion line keeps \\n escapes");
});

// ---------------------------------------------------------------------------
// Generated-page script integrity (pre-push gate)
// ---------------------------------------------------------------------------

// Extract every inline <script> body from a generated page and parse it.
// Marker assertions can't catch template-literal escaping bugs (a raw
// newline inside a JS string, a lost \d, ...) that kill the whole module
// in the browser while the HTML still looks fine — this can.
function assertInlineScriptsParse(html, label) {
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter((m) => !/src=|type="application\/ld\+json"/i.test(m[1]))
    .map((m) => m[2])
    .filter((body) => body.trim().length > 0);
  assert.ok(scripts.length > 0, `${label}: expected at least one inline script`);
  for (const body of scripts) {
    const parseable = body.replace(
      /^\s*import\s*\{[^}]*\}\s*from\s*"[^"]*";?/m,
      "const renderMarkdown = function () { return \"\"; };"
    );
    assert.doesNotThrow(() => new Function(parseable), `${label}: inline script must parse`);
  }
}

test("every generated admin/public page's inline scripts parse", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  const pages = [
    ["/admin/login", undefined],
    ["/admin", cookie],
    ["/admin/traffic", cookie],
    ["/admin/projects", cookie],
    ["/admin/projects/new", cookie],
    ["/admin/posts", cookie],
    ["/admin/posts/new", cookie],
    ["/admin/posts/hello/edit", cookie],
    ["/admin/posts/hello/preview", cookie],
  ];
  for (const [path, ck] of pages) {
    const res = await call(env, path, ck ? { headers: { cookie: ck } } : {});
    assert.equal(res.status, 200, path);
    assertInlineScriptsParse(await res.text(), path);
  }
});

test("wrangler.jsonc parses and declares exactly one IMAGES R2 binding", async () => {
  const { readFileSync } = await import("node:fs");
  const raw = readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8");
  const cfg = JSON.parse(raw.replace(/^\s*\/\/.*$/gm, ""));
  assert.equal(cfg.name, "personal-site");
  assert.deepEqual(cfg.d1_databases.map((d) => d.binding), ["DB"]);
  assert.deepEqual(cfg.r2_buckets, [{ binding: "IMAGES", bucket_name: "personal-site-images" }]);
});

test("preview banner links back to the edit screen (or form for unsaved posts)", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  const saved = await (await call(env, "/admin/posts/hello/preview", { headers: { cookie } })).text();
  assert.match(saved, /<a class="preview-back" href="\/admin\/posts\/hello\/edit">← Back to edit<\/a>/);

  const unsaved = await call(env, "/admin/posts", postForm({
    title: "Unsaved", slug: "unsaved", date: "2026-12-22", excerpt: "", body: "x.", status: "draft", action: "preview",
  }, cookie));
  assert.match(await unsaved.text(), /<a class="preview-back" href="\/admin\/posts\/new">← Back to the form<\/a>/);
});

// ---------------------------------------------------------------------------
// Expanded coverage (UI/label audit + push-safety batch)
// ---------------------------------------------------------------------------

test("redirects preserve path and query: www, /hub, and .html post URLs", async () => {
  const { env } = makeEnv();
  const www = await worker.fetch(new Request("https://www.skyjrat.com/posts/hello?x=1"), env);
  assert.equal(www.status, 301);
  assert.equal(www.headers.get("location"), "https://skyjrat.com/posts/hello?x=1");
  const hub = await call(env, "/hub/traffic?range=7");
  assert.equal(hub.status, 301);
  assert.equal(hub.headers.get("location"), "https://skyjrat.com/admin/traffic?range=7");
  const html = await call(env, "/posts/hello.html?from=nav");
  assert.equal(html.status, 301);
  assert.equal(html.headers.get("location"), "https://skyjrat.com/posts/hello?from=nav");
});

test("HEAD returns headers only and write methods are rejected on public pages", async () => {
  const { env } = makeEnv();
  const homeHead = await call(env, "/", { method: "HEAD" });
  assert.equal(homeHead.status, 200);
  assert.equal(await homeHead.text(), "");
  assert.equal((await call(env, "/", { method: "POST" })).status, 405);
  const postHead = await call(env, "/posts/hello", { method: "HEAD" });
  assert.equal(postHead.status, 200);
  assert.equal(await postHead.text(), "");
  assert.equal((await call(env, "/posts/missing", { method: "HEAD" })).status, 404);
  assert.equal((await call(env, "/posts/hello", { method: "POST" })).status, 405);
  assert.equal((await call(env, "/posts/not a slug")).status, 404);
  assert.equal((await call(env, "/track", { method: "GET" })).status, 405);
});

test("home hides hidden projects and drafts; feed/sitemap exclude drafts and survive empty content", async () => {
  const { env, db } = makeEnv();
  await call(env, "/"); // seed
  db.projects.set("secret", { slug: "secret", title: "Secret Project", blurb: "x", tags: "", url: "https://example.com", sort_order: 9, visible: 0, updated_at: 0 });
  db.posts.set("draft-secret", { slug: "draft-secret", title: "Draft Secret", excerpt: "", date: "2026-12-21", body: "x", status: "draft", created_at: 0, updated_at: 0 });
  const home = await (await call(env, "/")).text();
  assert.doesNotMatch(home, /Secret Project/);
  assert.doesNotMatch(home, /Draft Secret/);
  const feed = await (await call(env, "/feed.xml")).text();
  assert.doesNotMatch(feed, /Draft Secret/);
  // Empty content: feed still 200 with no items, sitemap only the home URL.
  db.posts.clear();
  const emptyFeed = await call(env, "/feed.xml");
  assert.equal(emptyFeed.status, 200);
  assert.doesNotMatch(await emptyFeed.text(), /<item>/);
  const emptyMap = await (await call(env, "/sitemap.xml")).text();
  assert.doesNotMatch(emptyMap, /\/posts\//);
  assert.match(emptyMap, /<loc>https:\/\/skyjrat\.com\/<\/loc>/);
});

test("post nav shows only the neighbours that exist at the ends of the list", async () => {
  const { env, db } = makeEnv();
  db.posts.set("newest", { slug: "newest", title: "Newest Post", excerpt: "", date: "2027-01-01", body: "x", status: "published", created_at: 0, updated_at: 0 });
  const newest = await (await call(env, "/posts/newest")).text();
  assert.doesNotMatch(newest, /← Newer/);
  assert.match(newest, /Older →/);
  const hello = await (await call(env, "/posts/hello")).text();
  assert.match(hello, /← Newer/); // hello is now the oldest: Newer only
  assert.doesNotMatch(hello, /Older →/);
});

test("traffic falls back to 28 days for unknown range values", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  for (const bad of ["abc", "999", "0", "2"]) {
    const body = await (await call(env, `/admin/traffic?range=${bad}`, { headers: { cookie } })).text();
    assert.match(body, /views · 28 days/, `range=${bad} should fall back to 28 days`);
    assert.match(body, /class="range-link active" href="\/admin\/traffic\?range=28"/);
  }
});

test("/track answers 204 even when the database binding is missing", async () => {
  const { env } = makeEnv();
  delete env.DB;
  assert.equal((await call(env, "/track", { method: "POST", body: JSON.stringify({ p: "/", r: "" }) })).status, 204);
});

test("track records '/' for malformed bodies and collapses non-page paths to /404", async () => {
  const { env, db } = makeEnv();
  assert.equal((await call(env, "/track", { method: "POST", body: "not json" })).status, 204);
  assert.equal(db.pageviews.length, 1);
  assert.equal(db.pageviews[0].path, "/");
  await call(env, "/track", postJson("/track", { p: "/css/styles.css", r: "" }));
  assert.equal(db.pageviews.at(-1).path, "/404");
});

test("login rate-limits after 10 failures from one IP, and misconfigured auth fails closed", async () => {
  const { env } = makeEnv();
  const ipHeaders = { "CF-Connecting-IP": "203.0.113.9" };
  for (let i = 0; i < 10; i++) {
    assert.equal((await call(env, "/admin/login", postJson("/admin/login", { password: "wrong" }, ipHeaders))).status, 401);
  }
  const blocked = await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }, ipHeaders));
  assert.equal(blocked.status, 429);
  const bare = { DB: new RouterDB(), ASSETS: fakeAssets() };
  assert.equal((await call(bare, "/admin/login", postJson("/admin/login", { password: "x" }))).status, 503);
});

test("isValidIp and clientLocation", () => {
  assert.equal(isValidIp("203.0.113.7"), true);
  assert.equal(isValidIp("999.1.1.1"), false);
  assert.equal(isValidIp("1.2.3"), false);
  assert.equal(isValidIp("2001:db8::1"), true);
  assert.equal(isValidIp("::1"), true);
  assert.equal(isValidIp("not-an-ip"), false);
  assert.equal(isValidIp(""), false);
  const located = clientLocation(new Request("https://skyjrat.com/admin/login", { headers: { "CF-IPCountry": "GB", "CF-IPCity": "London" } }));
  assert.deepEqual(located, { country: "GB", city: "London" });
  assert.deepEqual(clientLocation(new Request("https://skyjrat.com/admin/login")), { country: "-", city: "-" });
});

test("/admin/logins requires auth and lists attempts with IP and location", async () => {
  const { env, db } = makeEnv();
  assert.equal((await call(env, "/admin/logins")).status, 302);
  const failed = await call(env, "/admin/login", postJson("/admin/login", { password: "wrong" }, { "CF-Connecting-IP": "198.51.100.23", "CF-IPCountry": "DE", "CF-IPCity": "Berlin" }));
  assert.equal(failed.status, 401);
  const ok = await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }, { "CF-Connecting-IP": "203.0.113.7", "CF-IPCountry": "GB", "CF-IPCity": "London" }));
  assert.equal(ok.status, 302);
  assert.equal(db.loginEvents.length, 2);
  assert.equal(db.loginEvents[0].success, 0);
  assert.equal(db.loginEvents[1].success, 1);
  const cookie = (ok.headers.get("set-cookie") || "").split(";")[0];
  const page = await (await call(env, "/admin/logins", { headers: { cookie } })).text();
  assert.match(page, /198\.51\.100\.23/);
  assert.match(page, /Berlin, DE/);
  assert.match(page, /203\.0\.113\.7/);
  assert.match(page, /London, GB/);
  assert.match(page, />failed</);
  assert.match(page, />success</);
  assert.match(page, /session [A-Za-z0-9_-]{8}…/); // the live session is listed
  assert.match(page, /<a class="mono" href="https:\/\/ipinfo\.io\/198\.51\.100\.23" target="_blank" rel="noopener noreferrer">198\.51\.100\.23<\/a>/);
  assert.match(page, /<a class="mono" href="https:\/\/ipinfo\.io\/203\.0\.113\.7" target="_blank" rel="noopener noreferrer">203\.0\.113\.7<\/a>/); // session row too
});

test("blocking an IP rejects its logins with 403 until unblocked", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  const blocked = await call(env, "/admin/logins/block", postForm({ ip: "198.51.100.23" }, cookie));
  assert.equal(blocked.status, 303);
  assert.equal(db.blockedIps.has("198.51.100.23"), true);
  const loginHeaders = { "CF-Connecting-IP": "198.51.100.23" };
  assert.equal((await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }, loginHeaders))).status, 403);
  assert.equal((await call(env, "/admin/login", { headers: loginHeaders })).status, 403);
  assert.equal((await call(env, "/admin", { headers: loginHeaders })).status, 403);
  assert.equal((await call(env, "/admin/logins/unblock", postForm({ ip: "198.51.100.23" }, cookie))).status, 303);
  assert.equal(db.blockedIps.size, 0);
  assert.equal((await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }, loginHeaders))).status, 302);
});

test("blocking an IP revokes its live sessions immediately", async () => {
  const { env, db } = makeEnv();
  const intruder = await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }, { "CF-Connecting-IP": "198.51.100.99" }));
  const intruderCookie = (intruder.headers.get("set-cookie") || "").split(";")[0];
  assert.equal((await call(env, "/admin", { headers: { cookie: intruderCookie } })).status, 200);
  const cookie = await loginAs(env);
  assert.equal((await call(env, "/admin/logins/block", postForm({ ip: "198.51.100.99" }, cookie))).status, 303);
  assert.equal((await call(env, "/admin", { headers: { cookie: intruderCookie, "CF-Connecting-IP": "198.51.100.99" } })).status, 403);
});

test("revoking a session or an IP's sessions logs only that session out", async () => {
  const { env, db } = makeEnv();
  const loginWithIp = async (ip) => {
    const res = await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }, { "CF-Connecting-IP": ip }));
    return (res.headers.get("set-cookie") || "").split(";")[0];
  };
  const adminCookie = await loginWithIp("203.0.113.7");
  const otherCookie = await loginWithIp("203.0.113.8");
  const otherHash = [...db.sessions.entries()].find(([, v]) => v.ip === "203.0.113.8")?.[0];
  assert.ok(otherHash);
  assert.equal((await call(env, "/admin/logins/revoke-session", postForm({ token: otherHash }, adminCookie))).status, 303);
  assert.equal((await call(env, "/admin", { headers: { cookie: otherCookie } })).status, 302);
  assert.equal((await call(env, "/admin", { headers: { cookie: adminCookie } })).status, 200);
  const thirdCookie = await loginWithIp("203.0.113.9");
  assert.equal((await call(env, "/admin/logins/revoke-ip", postForm({ ip: "203.0.113.9" }, adminCookie))).status, 303);
  assert.equal((await call(env, "/admin", { headers: { cookie: thirdCookie } })).status, 302);
});

test("GET /privacy serves the stamped privacy page and the sitemap lists it", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/privacy");
  assert.equal(res.status, 200);
  const body = await res.text();
  assert.match(body, /<h1>Privacy<\/h1>/);
  assert.match(body, /legitimate interests/);
  assert.ok(cspNonce(res));
  const sitemap = await (await call(env, "/sitemap.xml")).text();
  assert.match(sitemap, /<loc>https:\/\/skyjrat\.com\/privacy<\/loc>/);
});

test("scheduled prune deletes only rows past their retention period", async () => {
  const { env, db } = makeEnv();
  const now = Date.now();
  const day = 86400000;
  db.pageviews.push(
    { path: "/", ts: now - 400 * day, country: "GB", referrer: "direct" },
    { path: "/", ts: now - 30 * day, country: "GB", referrer: "direct" },
  );
  db.loginEvents.push({ id: 1, ip: "1.1.1.1", ts: now - 100 * day, success: 0, country: "-", city: "-" }, { id: 2, ip: "1.1.1.1", ts: now - day, success: 1, country: "GB", city: "London" });
  db.attempts.push({ ip: "1.1.1.1", ts: now - 60 * 60 * 1000 }, { ip: "1.1.1.1", ts: now - 1000 });
  db.contactAttempts.push({ ip: "1.1.1.1", ts: now - 2 * 60 * 60 * 1000 }, { ip: "1.1.1.1", ts: now - 1000 });
  db.sessions.set("expired", { created_at: now - 40 * day, expires_at: now - day, ip: "1.1.1.1" });
  db.sessions.set("live", { created_at: now, expires_at: now + 30 * day, ip: "1.1.1.1" });
  await worker.scheduled({}, env, {});
  assert.equal(db.pageviews.length, 1);
  assert.equal(db.loginEvents.length, 1);
  assert.equal(db.attempts.length, 1);
  assert.equal(db.contactAttempts.length, 1);
  assert.equal(db.sessions.has("expired"), false);
  assert.equal(db.sessions.has("live"), true);
});

test("Revoke all sessions button clears every session, including the admin's own", async () => {
  const { env, db } = makeEnv();
  const loginWithIp = async (ip) => {
    const res = await call(env, "/admin/login", postJson("/admin/login", { password: "router-password" }, { "CF-Connecting-IP": ip }));
    return (res.headers.get("set-cookie") || "").split(";")[0];
  };
  const adminCookie = await loginWithIp("203.0.113.7");
  const otherCookie = await loginWithIp("203.0.113.8");
  const page = await (await call(env, "/admin/logins", { headers: { cookie: adminCookie } })).text();
  assert.match(page, /action="\/admin\/logins\/revoke-all"/);
  assert.match(page, />Revoke all sessions<\/button>/);
  assert.match(page, /action="\/admin\/logins\/revoke-ip"/); // per-IP revoke now on session rows too
  const res = await call(env, "/admin/logins/revoke-all", postForm({}, adminCookie));
  assert.equal(res.status, 303);
  assert.match(res.headers.get("location") || "", /\/admin\/login$/);
  assert.equal(db.sessions.size, 0);
  assert.equal((await call(env, "/admin", { headers: { cookie: adminCookie } })).status, 302);
  assert.equal((await call(env, "/admin", { headers: { cookie: otherCookie } })).status, 302);
});

test("admin gating: trailing slash, unknown paths, traffic gate, and image GET", async () => {
  const { env } = makeEnv();
  assert.equal((await call(env, "/admin/traffic")).status, 302);
  const cookie = await loginAs(env);
  assert.equal((await call(env, "/admin/", { headers: { cookie } })).status, 200);
  assert.equal((await call(env, "/admin/nope", { headers: { cookie } })).status, 404);
  assert.equal((await call(env, "/admin/images", { headers: { cookie } })).status, 405);
});

test("projects: new-form fields, uppercase slugs normalised, unknown slugs 404", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  const form = await (await call(env, "/admin/projects/new", { headers: { cookie } })).text();
  assert.match(form, /name="sort_order"/);
  assert.match(form, /name="visible"[^>]*checked/);
  const created = await call(env, "/admin/projects", postForm({
    title: "Case Test", slug: "My-Slug", blurb: "x", url: "https://example.com", visible: "on",
  }, cookie));
  assert.equal(created.status, 303);
  assert.ok(db.projects.has("my-slug"));
  assert.equal((await call(env, "/admin/projects/ghost/edit", { headers: { cookie } })).status, 404);
  assert.equal((await call(env, "/admin/projects/ghost", postForm({ title: "X", blurb: "y", url: "https://example.com" }, cookie))).status, 404);
});

test("posts: unknown slugs 404, bogus status defaults to draft, new form has upload box", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  assert.equal((await call(env, "/admin/posts/ghost/edit", { headers: { cookie } })).status, 404);
  assert.equal((await call(env, "/admin/posts/ghost", postForm({ title: "X", date: "2026-12-22", body: "y", status: "published" }, cookie))).status, 404);
  const form = await (await call(env, "/admin/posts/new", { headers: { cookie } })).text();
  assert.match(form, /id="image-upload-btn"/);
  assert.match(form, /id="image-file"/);
  const created = await call(env, "/admin/posts", postForm({
    title: "Bogus Status", slug: "bogus-status", date: "2026-12-22", body: "x", status: "published?",
  }, cookie));
  assert.equal(created.status, 303);
  assert.equal(db.posts.get("bogus-status").status, "draft");
});

test("images: missing file, missing binding, and HEAD serving", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  const empty = new FormData();
  assert.equal((await call(env, "/admin/images", { method: "POST", headers: { cookie }, body: empty })).status, 400);
  const { env: noBucket } = makeEnv();
  const bucketCookie = await loginAs(noBucket);
  delete noBucket.IMAGES;
  assert.equal((await call(noBucket, "/admin/images", { method: "POST", headers: { cookie: bucketCookie }, body: new FormData() })).status, 503);
  const png = new File([pngHeader(10, 10)], "p.png", { type: "image/png" });
  const fd = new FormData(); fd.append("image", png);
  const { url } = await (await call(env, "/admin/images", { method: "POST", headers: { cookie }, body: fd })).json();
  const head = await call(env, url, { method: "HEAD" });
  assert.equal(head.status, 200);
  assert.equal(head.headers.get("content-type"), "image/png");
  assert.equal(await head.text(), "");
});

test("markdown heading shift, soft-line joins, quotes and tables", () => {
  assert.match(renderMarkdown("# A\n\n### B\n\n###### C"), /<h2>A<\/h2>/);
  assert.match(renderMarkdown("# A\n\n### B\n\n###### C"), /<h4>B<\/h4>/);
  assert.match(renderMarkdown("# A\n\n### B\n\n###### C"), /<h6>C<\/h6>/);
  assert.match(renderMarkdown("line one\nline two"), /<p>line one line two<\/p>/);
  assert.match(renderMarkdown("> first\n> second"), /<blockquote><p>first second<\/p><\/blockquote>/);
  assert.match(renderMarkdown("| A |\n| --- |\n| 1 |"), /<table><thead><tr><th>A<\/th><\/tr><\/thead><tbody><tr><td>1<\/td><\/tr><\/tbody><\/table>/);
});

test("readingMinutes and formatPostDate edge cases", () => {
  assert.equal(readingMinutes(""), 1);
  assert.equal(readingMinutes("word"), 1);
  assert.equal(formatPostDate("2026-13-01"), "2026-13-01");
  assert.equal(formatPostDate("2026-02-29"), "29 Feb 2026"); // range-only validation here; real-date checks live in validatePost
  assert.equal(formatPostDate("2026-12-00"), "2026-12-00");
  assert.equal(formatPostDate(""), "");
});

test("security headers are attached to public and admin responses", async () => {
  const { env } = makeEnv();
  for (const path of ["/", "/admin/login"]) {
    const res = await call(env, path);
    assert.equal(res.status, 200, path);
    assert.match(res.headers.get("content-security-policy") || "", /script-src 'self' 'nonce-/);
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("referrer-policy"), "strict-origin-when-cross-origin");
  }
});

test("contact validation surfaces specific errors", async () => {
  const { env } = makeContactEnv();
  const badJson = await call(env, "/contact", { method: "POST", headers: { "content-type": "application/json" }, body: "not json" });
  assert.equal(badJson.status, 400);
  const noMessage = await call(env, "/contact", postJson("/contact", { name: "A", email: "a@example.com", message: "  " }));
  assert.equal(noMessage.status, 400);
  assert.match(await noMessage.text(), /please enter a message/);
});

// ---------------------------------------------------------------------------
// Post tags, JSON-LD, draft autosave
// ---------------------------------------------------------------------------

test("validatePost normalises tags and rejects oversized ones", () => {
  const ok = validatePost({ title: "T", slug: "t", date: "2026-12-01", body: "x", tags: " Meta , cloudflare, , meta " });
  assert.equal(ok.ok, true);
  assert.equal(ok.value.tags, "Meta, cloudflare, meta");
  assert.equal(validatePost({ title: "T", slug: "t", date: "2026-12-01", body: "x", tags: "x".repeat(41) }).ok, false);
});

test("tags surface on the home filter, post page chips, feed categories and JSON-LD", async () => {
  const { env } = makeEnv();
  await call(env, "/"); // seed (hello has tags: meta, cloudflare)
  const home = await (await call(env, "/")).text();
  assert.match(home, /class="tag-filter"/);
  assert.match(home, /data-filter="cloudflare"/);
  assert.match(home, /data-tags="meta cloudflare"/);
  const feed = await (await call(env, "/feed.xml")).text();
  assert.match(feed, /<category>meta<\/category>/);
  assert.match(feed, /<category>cloudflare<\/category>/);
  const post = await (await call(env, "/posts/hello")).text();
  assert.match(post, /<script type="application\/ld\+json"[^>]*>\{"@context"/);
  assert.match(post, /"keywords":"meta, cloudflare"/);
  assert.match(post, /class="post-tags"/);
});

test("tags persist through create and edit", async () => {
  const { env, db } = makeEnv();
  const cookie = await loginAs(env);
  await call(env, "/admin/posts", postForm({
    title: "Tagged", slug: "tagged", date: "2026-12-22", body: "x", status: "draft", tags: " One, two ",
  }, cookie));
  assert.equal(db.posts.get("tagged").tags, "One, two");
  await call(env, "/admin/posts/tagged", postForm({
    title: "Tagged", slug: "tagged", date: "2026-12-22", body: "x", status: "draft", tags: "three",
  }, cookie));
  assert.equal(db.posts.get("tagged").tags, "three");
});

test("post forms carry draft-autosave wiring (keyed storage, restore notice)", async () => {
  const { env } = makeEnv();
  const cookie = await loginAs(env);
  const fresh = await (await call(env, "/admin/posts/new", { headers: { cookie } })).text();
  assert.match(fresh, /data-draft-key="skyjrat:draft:new"/);
  assert.match(fresh, /id="draft-restore"/);
  assert.match(fresh, /skyjrat:draft/);
  const edit = await (await call(env, "/admin/posts/hello/edit", { headers: { cookie } })).text();
  assert.match(edit, /data-draft-key="skyjrat:draft:hello"/);
});
