/* =====================================================================
   Personal site — behavior
   - Theme toggle (persists to localStorage, follows system otherwise)
   - Reveal-on-scroll for cards/posts (IntersectionObserver)
   - Footer year
   ===================================================================== */

// ------------------------------ theme ------------------------------
(function () {
  var root = document.documentElement;
  var button = document.getElementById("theme-toggle");
  if (!button) return;

  function current() {
    return root.getAttribute("data-theme") === "dark" ? "dark" : "light";
  }

  function syncLabel() {
    button.setAttribute(
      "aria-label",
      current() === "dark" ? "Switch to light theme" : "Switch to dark theme"
    );
  }

  button.addEventListener("click", function () {
    var next = current() === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try {
      localStorage.setItem("theme", next);
    } catch (e) {
      /* private browsing — ignore */
    }
    syncLabel();
  });

  syncLabel();

  // Follow OS theme changes, but only when the user hasn't chosen manually.
  var mq = window.matchMedia("(prefers-color-scheme: dark)");
  function followSystem(e) {
    var saved = null;
    try {
      saved = localStorage.getItem("theme");
    } catch (err) {}
    if (saved === "light" || saved === "dark") return;
    root.setAttribute("data-theme", e.matches ? "dark" : "light");
  }
  if (mq.addEventListener) mq.addEventListener("change", followSystem);
  else if (mq.addListener) mq.addListener(followSystem); // older Safari
})();

// ------------------------------ posts ------------------------------
(function () {
  var list = document.getElementById("post-list");
  var posts = window.POSTS || [];
  if (!list || !posts.length) return; // keep the "nothing yet" placeholder

  function span(cls, text) {
    var s = document.createElement("span");
    s.className = cls;
    s.textContent = text; // textContent, never innerHTML — safe to write anything
    return s;
  }

  list.innerHTML = "";
  posts.forEach(function (p) {
    var li = document.createElement("li");
    var a = document.createElement("a");
    a.className = "post reveal";
    a.href = p.url || "#";
    if (p.date) a.appendChild(span("post-date", p.date + (p.minutes ? " · " + p.minutes + " min" : "")));
    a.appendChild(span("post-title", p.title));
    if (p.excerpt) a.appendChild(span("post-excerpt", p.excerpt));
    li.appendChild(a);
    list.appendChild(li);
  });
})();

// --------------------------- reveal on scroll -----------------------
(function () {
  // Arm the hidden state only now — if this script never runs, the
  // .reveal elements stay visible (see the CSS gate on .reveal-ready).
  document.documentElement.classList.add("reveal-ready");
  var els = Array.prototype.slice.call(document.querySelectorAll(".reveal"));
  if (!els.length) return;

  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduce || !("IntersectionObserver" in window)) {
    els.forEach(function (el) {
      el.classList.add("in");
    });
    return;
  }

  // Small stagger for sibling elements that reveal together.
  els.forEach(function (el) {
    var parent = el.parentElement;
    if (!parent) return;
    var siblings = Array.prototype
      .slice.call(parent.children)
      .filter(function (c) {
        return c.classList.contains("reveal");
      });
    el.style.transitionDelay = Math.min(siblings.indexOf(el), 5) * 70 + "ms";
  });

  var io = new IntersectionObserver(
    function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add("in");
          io.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.12, rootMargin: "0px 0px -40px 0px" }
  );

  els.forEach(function (el) {
    io.observe(el);
  });
})();

// --------------------------- contact form ---------------------------
(function () {
  var form = document.getElementById("contact-form");
  if (!form) return; // only the home page has one
  var status = document.getElementById("contact-status");
  var btn = form.querySelector("button[type=submit]");

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (btn.disabled) return; // in flight — don't double-submit
    btn.disabled = true;
    status.textContent = "";
    status.classList.remove("error");
    fetch("/contact", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: document.getElementById("contact-name").value,
        email: document.getElementById("contact-email").value,
        message: document.getElementById("contact-message").value,
        website: document.getElementById("contact-website").value,
      }),
    })
      .then(function (r) {
        return r
          .json()
          .catch(function () { return {}; })
          .then(function (d) {
            if (r.ok) {
              status.textContent = "Thanks — your message is on its way.";
              form.reset();
            } else {
              status.textContent = d.error || "Something went wrong — please try again.";
              status.classList.add("error");
            }
            btn.disabled = false;
          });
      })
      .catch(function () {
        status.textContent = "Network error — please try again.";
        status.classList.add("error");
        btn.disabled = false;
      });
  });
})();

// --------------------------- post navigation ---------------------------
(function () {
  var nav = document.getElementById("post-nav");
  var posts = window.POSTS || [];
  if (!nav || !posts.length) return;
  var current = location.pathname.replace(/\.html$/, "");
  var index = -1;
  for (var i = 0; i < posts.length; i++) {
    if (posts[i].url === current) { index = i; break; }
  }
  if (index === -1) return;

  function link(post, label) {
    var a = document.createElement("a");
    a.className = "post-nav-link";
    a.href = post.url;
    var l = document.createElement("span");
    l.className = "post-nav-label";
    l.textContent = label;
    var t = document.createElement("span");
    t.className = "post-nav-title";
    t.textContent = post.title;
    a.appendChild(l);
    a.appendChild(t);
    return a;
  }
  // posts.js is newest-first: index-1 is the newer post, index+1 the older.
  if (index > 0) nav.appendChild(link(posts[index - 1], "\u2190 Newer"));
  if (index < posts.length - 1) {
    var older = link(posts[index + 1], "Older \u2192");
    older.classList.add("next");
    nav.appendChild(older);
  }
})();

// ------------------------------ footer ------------------------------
// Not every page has a footer (e.g. 404.html) — guard against a missing
// element so the script never throws on pages without one.
var yearEl = document.getElementById("year");
if (yearEl) yearEl.textContent = new Date().getFullYear();
