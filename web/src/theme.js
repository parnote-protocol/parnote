/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Parnote theme toggle. Respects prefers-color-scheme; stores an explicit choice (not a secret) in localStorage. */
(function () {
  "use strict";
  var KEY = "parnote-theme";
  var root = document.documentElement;
  var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function stored() {
    try { var v = localStorage.getItem(KEY); return v === "light" || v === "dark" ? v : null; }
    catch (e) { return null; }
  }
  function effective() {
    var attr = root.getAttribute("data-theme");
    if (attr === "light" || attr === "dark") return attr;
    return stored() || (media && media.matches ? "dark" : "light");
  }

  /* Apply a stored choice before first paint to avoid a flash. */
  var initial = stored();
  if (initial) root.setAttribute("data-theme", initial);

  function sync(button) {
    var dark = effective() === "dark";
    button.setAttribute("aria-pressed", dark ? "true" : "false");
    button.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
    /* Collapse the two media-scoped theme-color tags into one explicit tag. */
    var meta = document.querySelectorAll('meta[name="theme-color"]');
    for (var i = 1; i < meta.length; i++) meta[i].parentNode.removeChild(meta[i]);
    if (meta.length) {
      meta[0].removeAttribute("media");
      meta[0].setAttribute("content", dark ? "#121513" : "#F6F3EC");
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var button = document.querySelector(".theme-toggle");
    if (!button) return;
    button.hidden = false;
    sync(button);
    button.addEventListener("click", function () {
      var next = effective() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem(KEY, next); } catch (e) { /* storage unavailable */ }
      sync(button);
    });
    if (media && media.addEventListener) {
      media.addEventListener("change", function () { if (!root.hasAttribute("data-theme")) sync(button); });
    }
  });
})();
