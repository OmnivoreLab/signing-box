// theme.js: the theme the person chose in the Caphub app's Settings, the same bytes on every Caphub page (the keys page,
// the ledger, My ledger, the docs). A classic script in <head> (no module, so it runs before the first paint; no inline
// script). The app writes its choice into a cookie on the environment's parent domain: "light" or "dark", nothing else.
// This file only reads it: exactly one cookie of the environment's name with exactly "light" or "dark" sets
// <html data-theme>; missing, two of the same name, or anything else is "dark", the app's default. The value is only
// compared, never written into the page. It reads again when the tab becomes visible, so an open page follows. Looks only:
// nothing is decided by it.
//
// The environment: the page's own host, from the table below; a page on another host may name it on the script tag
// (data-environment="dev" | "staging" | "production"). An unknown host reads no cookie and is dark. Staging never reads
// production's cookie.
(function () {
  "use strict";
  var HOSTS = {
    "keys.capcore.dev": "dev", "ledger.capcore.dev": "dev", "docs.capcore.dev": "dev",
    "keys-staging.caphub.app": "staging", "keys-staging1.caphub.app": "staging", "ledger-staging.caphub.app": "staging",
    "keys.caphub.app": "production",
  };
  var COOKIE = { dev: "caphub_theme", staging: "caphub_theme_staging", production: "caphub_theme" };
  var root = document.documentElement;
  var me = document.currentScript;
  var named = me && me.dataset ? me.dataset.environment : undefined;
  var env = Object.prototype.hasOwnProperty.call(COOKIE, named) ? named
    : Object.prototype.hasOwnProperty.call(HOSTS, location.hostname) ? HOSTS[location.hostname] : null;

  /** The theme from a cookie string: exactly one `name=light|dark`, else "dark". */
  function themeOf(cookies, name) {
    if (!name || typeof cookies !== "string") return "dark";
    var found = null, count = 0;
    var parts = cookies.split(";");
    for (var i = 0; i < parts.length; i++) {
      // Only the space after the separator goes ("a=1; b=2"); the value is compared as it stands, so "light " is not light.
      var p = parts[i].replace(/^ +/, "");
      var at = p.indexOf("=");
      if (at < 0 || p.slice(0, at) !== name) continue;
      count++;
      found = p.slice(at + 1);
    }
    return count === 1 && (found === "light" || found === "dark") ? found : "dark";
  }
  function apply() {
    var t = themeOf(env ? document.cookie : "", env ? COOKIE[env] : null);
    if (root.getAttribute("data-theme") !== t) root.setAttribute("data-theme", t);
  }
  apply();
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") apply();
  });
})();
