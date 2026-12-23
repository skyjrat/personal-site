/* =====================================================================
   Personal site — behavior
   - Theme toggle (persists to localStorage, follows system otherwise)
   - Reveal-on-scroll for cards/posts (IntersectionObserver)
   - Contact form (POSTs to /contact)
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
    button.setAttribute("aria-pressed", String(current() === "dark"));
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

  // Field order is also the focus order when several fields are wrong.
  var fields = [
    { key: "name", el: document.getElementById("contact-name") },
    { key: "email", el: document.getElementById("contact-email") },
    { key: "message", el: document.getElementById("contact-message") },
  ];
  fields.forEach(function (f) { f.errorEl = document.getElementById(f.el.id + "-error"); });

  function showError(field, message) {
    field.errorEl.textContent = message;
    field.errorEl.hidden = false;
    field.el.setAttribute("aria-invalid", "true");
    field.el.setAttribute("aria-describedby", field.errorEl.id);
  }
  function clearError(field) {
    field.errorEl.textContent = "";
    field.errorEl.hidden = true;
    field.el.removeAttribute("aria-invalid");
    field.el.removeAttribute("aria-describedby");
  }
  function showErrors(errors) {
    var first = null;
    fields.forEach(function (f) {
      if (errors[f.key]) { showError(f, errors[f.key]); if (!first) first = f.el; }
      else clearError(f);
    });
    if (first) first.focus();
  }
  function clearErrors() { fields.forEach(clearError); }

  // Mirrors validateContact in src/worker.js; the server stays the
  // authority and its per-field `errors` are shown the same way.
  function validate(values) {
    var errors = {};
    var name = values.name.trim();
    var email = values.email.trim();
    var message = values.message.trim();
    if (!name || name.length > 80 || /[\r\n]/.test(name)) errors.name = "please enter your name";
    if (!email || email.length > 254 || /[\r\n]/.test(email) || !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email)) {
      errors.email = "please enter a valid email address";
    }
    if (!message || message.length > 4000) errors.message = "please enter a message (up to 4000 characters)";
    return errors;
  }

  fields.forEach(function (f) {
    f.el.addEventListener("input", function () { clearError(f); });
  });

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (btn.disabled) return; // in flight — don't double-submit
    var values = {
      name: document.getElementById("contact-name").value,
      email: document.getElementById("contact-email").value,
      message: document.getElementById("contact-message").value,
      website: document.getElementById("contact-website").value,
    };
    var errors = validate(values);
    if (Object.keys(errors).length) {
      status.textContent = "";
      status.classList.remove("error");
      showErrors(errors);
      return; // no fetch — invalid input never reaches the server
    }
    clearErrors();
    btn.disabled = true;
    status.textContent = "";
    status.classList.remove("error");
    fetch("/contact", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(values),
    })
      .then(function (r) {
        return r
          .json()
          .catch(function () { return {}; })
          .then(function (d) {
            if (r.ok) {
              clearErrors();
              status.textContent = "Thanks — your message is on its way.";
              form.reset();
            } else if (d.errors && typeof d.errors === "object" && Object.keys(d.errors).length) {
              showErrors(d.errors);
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

// --------------------------- tag filter -----------------------------
(function () {
  var filter = document.querySelector(".tag-filter");
  if (!filter) return; // only the home Writing section has one
  var list = document.querySelector(".post-list");
  if (!list) return;
  var items = Array.prototype.slice.call(list.children);
  filter.addEventListener("click", function (e) {
    var btn = e.target.closest(".tag-filter-btn");
    if (!btn) return;
    filter.querySelectorAll(".tag-filter-btn").forEach(function (b) {
      var on = b === btn;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
    var wanted = btn.getAttribute("data-filter");
    items.forEach(function (li) {
      var tags = (li.getAttribute("data-tags") || "").split(" ").filter(Boolean);
      li.classList.toggle("filtered-out", wanted !== "" && !tags.includes(wanted));
    });
  });
})();

// ------------------------------ footer ------------------------------
// Not every page has a footer (e.g. 404.html) — guard against a missing
// element so the script never throws on pages without one.
var yearEl = document.getElementById("year");
if (yearEl) yearEl.textContent = new Date().getFullYear();
