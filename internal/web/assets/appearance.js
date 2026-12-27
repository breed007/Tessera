"use strict";

// Appearance, text size and density, applied before the first paint.
//
// This file is loaded synchronously from <head> (the CSP allows no inline
// script), so it runs before the body is drawn and a dark-mode user never sees
// a light flash. It reads the last choice this browser saw from localStorage;
// once signed in, app.js reconciles it with the choice stored on the account
// (GET /api/v1/me) and writes the result back here for the next first paint.
// localStorage can be unavailable (private modes, disabled storage), so every
// access is guarded and the defaults apply.
//
// System is the default: no data-theme attribute, so tokens.css follows the
// browser's prefers-color-scheme and keeps following it if the OS switches.
(function () {
  var KEYS = { appearance: "tessera.appearance", text_size: "tessera.textSize", density: "tessera.density" };
  var ALLOWED = {
    appearance: ["light", "dark", "system"],
    text_size: ["default", "large"],
    density: ["comfortable", "compact"],
  };
  var DEFAULTS = { appearance: "system", text_size: "default", density: "comfortable" };

  function valid(field, v) { return ALLOWED[field].indexOf(v) !== -1; }

  function read() {
    var out = { appearance: DEFAULTS.appearance, text_size: DEFAULTS.text_size, density: DEFAULTS.density };
    for (var f in KEYS) {
      try {
        var v = window.localStorage.getItem(KEYS[f]);
        if (valid(f, v)) out[f] = v;
      } catch (e) { /* storage unavailable: keep the default */ }
    }
    // A signed-in account's saved choice wins over this browser's copy, as in
    // reconcile below. The server puts it in the tessera_prefs cookie on the
    // page response ("dark.large.compact"), so it is here before the first
    // paint even in a browser that has never seen the account.
    var m = /(?:^|;\s*)tessera_prefs=([a-z]+)\.([a-z]+)\.([a-z]+)/.exec(document.cookie || "");
    if (m) {
      if (valid("appearance", m[1])) out.appearance = m[1];
      if (valid("text_size", m[2])) out.text_size = m[2];
      if (valid("density", m[3])) out.density = m[3];
    }
    return out;
  }

  function write(p) {
    for (var f in KEYS) {
      try { window.localStorage.setItem(KEYS[f], p[f]); } catch (e) { /* best effort */ }
    }
  }

  var current = read();

  function paint(p) {
    var root = document.documentElement;
    if (p.appearance === "light" || p.appearance === "dark") root.setAttribute("data-theme", p.appearance);
    else root.removeAttribute("data-theme");
    if (p.text_size === "large") root.setAttribute("data-text-size", "large");
    else root.removeAttribute("data-text-size");
    if (p.density === "compact") root.setAttribute("data-density", "compact");
    else root.removeAttribute("data-density");
    var pressed = document.querySelectorAll("[data-appearance-choice]");
    for (var i = 0; i < pressed.length; i++) {
      pressed[i].setAttribute("aria-pressed", String(pressed[i].getAttribute("data-appearance-choice") === p.appearance));
    }
  }

  paint(current);

  // apply merges a partial set of preferences, ignores anything outside the
  // allowed words, repaints, and remembers the result in this browser.
  function apply(partial) {
    var next = { appearance: current.appearance, text_size: current.text_size, density: current.density };
    for (var f in KEYS) {
      if (partial && valid(f, partial[f])) next[f] = partial[f];
    }
    current = next;
    write(current);
    paint(current);
    return get();
  }

  function get() { return { appearance: current.appearance, text_size: current.text_size, density: current.density }; }

  // renderSwitch fills el with the Light / Dark / System choice. onChoose, when
  // given, is called after the change is applied locally (app.js uses it to
  // save the choice on the account).
  function renderSwitch(el, onChoose) {
    if (!el) return;
    el.classList.add("segmented");
    el.setAttribute("role", "group");
    el.setAttribute("aria-label", "Appearance");
    el.innerHTML = "";
    [["light", "Light"], ["dark", "Dark"], ["system", "System"]].forEach(function (c) {
      var b = document.createElement("button");
      b.type = "button";
      b.textContent = c[1];
      b.setAttribute("data-appearance-choice", c[0]);
      b.setAttribute("aria-pressed", String(current.appearance === c[0]));
      b.addEventListener("click", function () {
        apply({ appearance: c[0] });
        if (onChoose) onChoose(get());
        else markChosenSignedOut();
      });
      el.appendChild(b);
    });
  }

  // The localStorage copy is whatever the last user of this browser chose, so
  // it may not belong to the person signing in next. It is carried onto an
  // account only when it was chosen on the sign-in page in this browser
  // session, which a sessionStorage flag records; sign-out clears the flag.
  var CHOSEN = "tessera.chosenSignedOut";
  function markChosenSignedOut() {
    try { window.sessionStorage.setItem(CHOSEN, "1"); } catch (e) { /* best effort */ }
    setFromAccount(false);
  }

  // FROM_ACCOUNT records that this browser's copy came from a signed-in
  // account rather than from the sign-in page. When the server ends that
  // session (it expired, or was signed out elsewhere), the copy is the
  // account's and is dropped like on sign-out; a choice made on the sign-in
  // page is the browser's own and stays.
  var FROM_ACCOUNT = "tessera.prefsFromAccount";
  function setFromAccount(on) {
    try {
      if (on) window.localStorage.setItem(FROM_ACCOUNT, "1");
      else window.localStorage.removeItem(FROM_ACCOUNT);
    } catch (e) { /* best effort */ }
  }
  function fromAccount() {
    try { return window.localStorage.getItem(FROM_ACCOUNT) === "1"; } catch (e) { return false; }
  }
  function forgetChoice() {
    try { window.sessionStorage.removeItem(CHOSEN); } catch (e) { /* best effort */ }
  }
  function chosenSignedOut() {
    try { return window.sessionStorage.getItem(CHOSEN) === "1"; } catch (e) { return false; }
  }

  // reconcile settles the signed-in account's preferences against this
  // browser's copy and returns the set to save on the account, or null:
  //   - the account has saved preferences: they win, nothing to save;
  //   - it has none and a choice was made on the sign-in page this session:
  //     that choice is saved to the account;
  //   - it has none otherwise: the defaults apply, and the previous user's
  //     choice is not written to someone else's account.
  function reconcile(server) {
    var carry = chosenSignedOut();
    forgetChoice();
    setFromAccount(true);
    if (server && server.updated_at) { apply(server); return null; }
    if (carry) return get();
    apply(DEFAULTS);
    return null;
  }

  // signOut drops this browser's copy, so the sign-in page that follows is in
  // the defaults (System) rather than the last user's theme and text size.
  function signOut() {
    forgetChoice();
    setFromAccount(false);
    for (var f in KEYS) {
      try { window.localStorage.removeItem(KEYS[f]); } catch (e) { /* best effort */ }
    }
    current = { appearance: DEFAULTS.appearance, text_size: DEFAULTS.text_size, density: DEFAULTS.density };
    paint(current);
  }

  // sessionEnded is for a sign-in page reached without signing out: the
  // server no longer knows the session. An account's choice is reset to the
  // defaults as on sign-out; a sign-in page choice is kept.
  function sessionEnded() {
    if (fromAccount()) signOut();
  }

  window.TesseraAppearance = {
    get: get, apply: apply, renderSwitch: renderSwitch, defaults: DEFAULTS,
    reconcile: reconcile, forgetChoice: forgetChoice, signOut: signOut, sessionEnded: sessionEnded,
  };
})();
