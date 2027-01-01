// Markdown renderer (subset) — shared by the Worker (server rendering of
// published posts and previews) and the admin post form's live preview,
// so the two can never drift apart. Served as a static asset at
// /js/markdown.js and bundled into the Worker via import.
// Escapes by default; only allowlisted tags are ever emitted. Supports:
// headings (##+ renders one level deeper than the post title, so `##`
// -> h3), paragraphs, bold/italic (asterisks), inline code, fenced code
// blocks, links and images (http/https, root- or hash-relative only),
// lists, blockquotes, tables, and --- rules. Images always get
// loading="lazy" decoding="async"; when the caller passes a dimensions
// map (src -> { width, height }, e.g. from R2 metadata for /images/),
// width/height attributes are emitted so the browser reserves space and
// the page does not shift as images load.

export function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[c]);
}

// Markdown renderer (subset) — escapes by default; only allowlisted tags
// are ever emitted. Supports: headings (##+ renders one level deeper than
// the post title, so `##` -> h3), paragraphs, bold/italic (asterisks),
// inline code, fenced code blocks, links and images (http/https, root- or
// hash-relative only), lists, blockquotes, tables, and --- rules.
// ---------------------------------------------------------------------------

export function isSafeUrl(url) {
  return (
    typeof url === "string" &&
    url.length > 0 &&
    !/[\u0000-\u0020\u007f]/.test(url) &&
    // Backslashes: browsers treat "/\\evil" as "//evil" for special
    // schemes, so a backslash anywhere can turn a path into a host.
    !url.includes("\\") &&
    !url.startsWith("//") &&
    /^(https?:\/\/|\/|#|mailto:)/i.test(url)
  );
}

function renderInline(text, dimensions) {
  // Drop NUL bytes first: code spans are protected with \u0000 placeholders
  // below, so a literal NUL in the source could collide with the restore
  // step and inject a <code> element from plain text.
  let out = escapeHtml(String(text).replace(/\u0000/g, ""));
  // Code spans first: protect their contents from every later transform.
  const codes = [];
  out = out.replace(/`([^`\n]+)`/g, (m, code) => {
    codes.push(`<code>${code}</code>`);
    return `\u0000${codes.length - 1}\u0000`;
  });
  // Images before links (the leading ! distinguishes them). A known
  // intrinsic size reserves layout space (no CLS); unknown sizes still
  // load lazily so they never block first paint.
  out = out.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (m, alt, url) => {
    if (!isSafeUrl(url)) return alt;
    const dims = dimensions?.get(url);
    const size =
      dims && Number.isInteger(dims.width) && Number.isInteger(dims.height) && dims.width > 0 && dims.height > 0
        ? ` width="${dims.width}" height="${dims.height}"`
        : "";
    return `<img src="${url}" alt="${alt}"${size} loading="lazy" decoding="async" />`;
  });
  out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  out = out.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, label, url) =>
    isSafeUrl(url) ? `<a href="${url}">${label}</a>` : label
  );
  out = out.replace(/\*([^*]+)\*/g, "<em>$1</em>");
  return out.replace(/\u0000(\d+)\u0000/g, (m, idx) => codes[Number(idx)]);
}

export function renderMarkdown(body, dimensions) {
  const lines = String(body ?? "").replace(/\r\n?/g, "\n").split("\n");
  const isBlank = (l) => l.trim() === "";
  const isFence = (l) => /^```[A-Za-z0-9+-]*\s*$/.test(l);
  const isHeading = (l) => /^#{1,6}[ \t]+\S/.test(l);
  const isHr = (l) => /^([-*_])\s*(\1\s*){2,}$/.test(l.trim());
  const isQuote = (l) => /^>\s?/.test(l);
  const isUnordered = (l) => /^[-*] /.test(l);
  const isOrdered = (l) => /^\d+\. /.test(l);
  const isTableHeader = (l, next) =>
    l.includes("|") && next !== undefined && /^\s*\|?[\s:|-]+\|?\s*$/.test(next) && next.includes("-");
  const startsBlock = (l, next) =>
    isFence(l) || isHeading(l) || isHr(l) || isQuote(l) || isUnordered(l) || isOrdered(l) || isTableHeader(l, next);

  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (isBlank(line)) { i++; continue; }

    if (isFence(line)) {
      const lang = line.slice(3).trim();
      i++;
      const codeLines = [];
      while (i < lines.length && !/^```\s*$/.test(lines[i])) { codeLines.push(lines[i]); i++; }
      i++; // closing fence (or EOF)
      const cls = lang ? ` class="language-${escapeHtml(lang.toLowerCase())}"` : "";
      out.push(`<pre><code${cls}>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
      continue;
    }

    const h = line.match(/^(#{1,6})[ \t]+(.+)$/);
    if (h) {
      const level = Math.min(2 + h[1].length - 1, 6); // # -> h2, ## -> h3, ...
      out.push(`<h${level}>${renderInline(h[2].trim(), dimensions)}</h${level}>`);
      i++;
      continue;
    }

    if (isHr(line)) { out.push("<hr />"); i++; continue; }

    if (isTableHeader(line, lines[i + 1])) {
      const splitRow = (row) => row.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const header = splitRow(line);
      const rows = [];
      i += 2; // header + separator
      while (i < lines.length && !isBlank(lines[i]) && lines[i].includes("|")) {
        rows.push(splitRow(lines[i])); i++;
      }
      out.push(
        `<table><thead><tr>${header.map((c) => `<th>${renderInline(c, dimensions)}</th>`).join("")}</tr></thead>` +
          `<tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${renderInline(c, dimensions)}</td>`).join("")}</tr>`).join("")}</tbody></table>`
      );
      continue;
    }

    if (isQuote(line)) {
      const quoted = [];
      while (i < lines.length && isQuote(lines[i])) { quoted.push(lines[i].replace(/^>\s?/, "")); i++; }
      out.push(`<blockquote><p>${renderInline(quoted.join(" "), dimensions)}</p></blockquote>`);
      continue;
    }

    if (isUnordered(line) || isOrdered(line)) {
      const ordered = isOrdered(line);
      const items = [];
      while (i < lines.length && (ordered ? isOrdered(lines[i]) : isUnordered(lines[i]))) {
        items.push(lines[i].replace(/^(?:[-*]|\d+\.) /, "")); i++;
      }
      const tag = ordered ? "ol" : "ul";
      out.push(`<${tag}>${items.map((it) => `<li>${renderInline(it, dimensions)}</li>`).join("")}</${tag}>`);
      continue;
    }

    const para = [];
    while (i < lines.length && !isBlank(lines[i]) && !startsBlock(lines[i], lines[i + 1])) {
      para.push(lines[i].trim()); i++;
    }
    if (para.length) out.push(`<p>${renderInline(para.join(" "), dimensions)}</p>`);
  }
  return out.join("\n");
}
