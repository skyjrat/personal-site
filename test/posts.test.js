// Shape contract for src/assets/js/posts.js — the Writing list, the
// prev/next nav, and the hand-maintained feed.xml all depend on it.
import { test } from "node:test";
import assert from "node:assert/strict";

test("posts.js entries carry the fields the feed and nav rely on", async () => {
  globalThis.window = {};
  await import("../src/assets/js/posts.js");
  const posts = globalThis.window.POSTS;
  assert.ok(Array.isArray(posts) && posts.length > 0);
  for (const p of posts) {
    assert.equal(typeof p.title, "string");
    assert.ok(p.title.length > 0);
    assert.equal(typeof p.excerpt, "string");
    assert.match(p.dateISO, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(!Number.isNaN(Date.parse(p.dateISO)), `dateISO parses: ${p.dateISO}`);
    assert.ok(Number.isInteger(p.minutes) && p.minutes >= 1);
    assert.ok(p.url.startsWith("/") || p.url.startsWith("https://"), `url is internal or https: ${p.url}`);
  }
  // Newest first (the post-nav logic depends on this ordering).
  const sorted = [...posts].sort((a, b) => b.dateISO.localeCompare(a.dateISO));
  assert.deepEqual(
    posts.map((p) => p.dateISO),
    sorted.map((p) => p.dateISO)
  );
});
