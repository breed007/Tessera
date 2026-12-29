// Settings, users, API tokens, backup and restore, and the guided start after
// first-run setup (docs/design-2.0.md §7, milestone U7).
//
// This file holds what can be decided without a page: which sections a role
// sees, the words for roles and scan ranges, and the HTML for each section.
// app.js fetches /api/v1/settings, /users, /tokens and the rest, reads the
// forms and sends the changes. jstest/settings.test.mjs runs it under Node.
"use strict";

(function (root) {
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const num = (n) => Number(n || 0).toLocaleString("en-US");
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many}`;
  const zeroTime = (t) => !t || String(t).startsWith("0001");
  const defaultWhen = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const timeHTML = (iso, when) => `<time datetime="${esc(iso)}">${esc(when(iso))}</time>`;

  // ── sections and roles ──

  // Grouped by what people change. Operators and viewers get their own
  // appearance and password, and About; the rest is for administrators, and
  // the server refuses it to anyone else whatever this list says.
  const SECTIONS = [
    { id: "appearance", name: "Appearance", admin: false },
    { id: "account", name: "Your account", admin: false },
    { id: "scanning", name: "Scanning", admin: true },
    { id: "sources", name: "Sources", admin: true },
    { id: "notifications", name: "Notifications", admin: true },
    { id: "users", name: "Users", admin: true },
    { id: "tokens", name: "API tokens", admin: true },
    { id: "backup", name: "Backup and restore", admin: true },
    { id: "server", name: "Server", admin: true },
    { id: "icons", name: "Device icons", admin: true },
    { id: "about", name: "About", admin: false },
  ];

  const sectionsFor = (isAdmin) => SECTIONS.filter((s) => isAdmin || !s.admin);

  // sectionFor resolves a requested section for this user: an unknown one
  // opens Appearance, and an administrator's section asked for by anyone
  // else opens Appearance with a note saying why.
  function sectionFor(id, isAdmin) {
    const s = SECTIONS.find((x) => x.id === id);
    if (!s) return { id: "appearance", refused: "" };
    if (s.admin && !isAdmin) return { id: "appearance", refused: s.name };
    return { id: s.id, refused: "" };
  }

  function navHTML(current, isAdmin) {
    return `<ul>${sectionsFor(isAdmin).map((s) =>
      `<li><a href="#settings?section=${s.id}" data-section="${s.id}"${s.id === current ? ' aria-current="page"' : ""}>${esc(s.name)}</a></li>`).join("")}</ul>`;
  }

  const ROLE_ORDER = ["viewer", "operator", "admin"];
  const ROLES = {
    admin: {
      name: "Administrator",
      what: "Everything an operator does, plus Settings, users, API tokens, and backup and restore. Sees hidden devices.",
    },
    operator: {
      name: "Operator",
      what: "Looks after the inventory: renames and tags devices, settles disagreements between sources, accepts findings, manages exclusions, rescans and forgets devices. Sees hidden devices. Never sees Settings or a stored credential.",
    },
    viewer: {
      name: "Viewer",
      what: "Reads the inventory and changes nothing. Never sees a hidden device, or any trace of one. Suits a wall display or a reporting token.",
    },
  };
  const roleName = (r) => (ROLES[r] ? ROLES[r].name : String(r || ""));

  function rolesHTML() {
    return `<dl class="set-roles">${ROLE_ORDER.slice().reverse().map((r) =>
      `<div><dt>${esc(ROLES[r].name)}</dt><dd>${esc(ROLES[r].what)}</dd></div>`).join("")}</dl>`;
  }

  // roleRadios is a role choice with each role's description beside it.
  function roleRadios(name, selected, idPrefix) {
    return `<fieldset class="set-radios"><legend>Role</legend>${ROLE_ORDER.map((r) =>
      `<label class="check" for="${idPrefix}-${r}"><input type="radio" id="${idPrefix}-${r}" name="${name}" value="${r}"${r === selected ? " checked" : ""}>` +
      `<span><b>${esc(ROLES[r].name)}</b> <span class="hint">${esc(ROLES[r].what)}</span></span></label>`).join("")}</fieldset>`;
  }

  // ── form pieces ──

  const field = (id, label, value, opts) => {
    const o = opts || {};
    const hint = o.hint ? `<p class="hint" id="${id}-hint">${o.hint}</p>` : "";
    const attrs = `${o.hint ? ` aria-describedby="${id}-hint"` : ""}${o.placeholder ? ` placeholder="${esc(o.placeholder)}"` : ""}${o.inputmode ? ` inputmode="${o.inputmode}"` : ""} autocomplete="${o.autocomplete || "off"}" spellcheck="false"`;
    const input = o.multiline
      ? `<textarea class="input" id="${id}" name="${o.name || id}" rows="${o.rows || 3}"${attrs}>${esc(value)}</textarea>`
      : `<input class="input" type="${o.type || "text"}" id="${id}" name="${o.name || id}" value="${esc(value)}"${attrs}>`;
    return `<div class="control"><label for="${id}">${esc(label)}</label>${input}${hint}</div>`;
  };
  const check = (id, label, on, hint) =>
    `<div class="set-check"><label class="check" for="${id}"><input type="checkbox" id="${id}" name="${id}"${on ? " checked" : ""}>` +
    `<span>${esc(label)}${hint ? ` <span class="hint">${esc(hint)}</span>` : ""}</span></label></div>`;
  const select = (id, label, value, options, hint) =>
    `<div class="control"><label for="${id}">${esc(label)}</label><select class="select" id="${id}" name="${id}"${hint ? ` aria-describedby="${id}-hint"` : ""}>` +
    options.map(([v, l]) => `<option value="${esc(v)}"${String(v) === String(value) ? " selected" : ""}>${esc(l)}</option>`).join("") +
    `</select>${hint ? `<p class="hint" id="${id}-hint">${esc(hint)}</p>` : ""}</div>`;
  const lines = (list) => (list || []).join("\n");

  // secretHTML is a write-only credential. A stored one is shown as set,
  // never echoed, with Replace and Clear; app.js keeps the choice in
  // data-state (set, replace, clear or unset) and sends only what changed.
  // secretStates merges which secrets are stored (secrets_set) with which
  // the service's environment supplies (secrets_env) into one state per
  // secret: "set", "env" (environment only), "both" (stored, overriding the
  // environment) or "" (neither).
  function secretStates(stored, env) {
    const one = (a, b) => (a && b ? "both" : a ? "set" : b ? "env" : "");
    const out = {};
    const st = stored || {};
    const en = env || {};
    for (const k of new Set([...Object.keys(st), ...Object.keys(en)])) {
      if (Array.isArray(st[k]) || Array.isArray(en[k])) {
        const a = st[k] || [];
        const b = en[k] || [];
        out[k] = Array.from({ length: Math.max(a.length, b.length) }, (_, i) => one(a[i], b[i]));
      } else {
        out[k] = one(st[k], en[k]);
      }
    }
    return out;
  }

  const ENV_HINT = "Settings cannot change or clear it. To change it, edit the environment of the Tessera service and restart it.";

  // secretHTML draws a write-only secret field. state is "set", "env",
  // "both" or "" (true and false are read as "set" and "").
  function secretHTML(name, label, state, canStore, hint) {
    const id = "sec-" + name.replace(/[^a-z0-9]+/gi, "-");
    const st = state === true ? "set" : state || "";
    if (st === "env") {
      return `<div class="control secret" data-secret="${esc(name)}" data-state="env"><span class="label">${esc(label)}</span>` +
        `<p class="secret-state"><span class="secret-word">Set in the environment</span></p>` +
        `<p class="hint">${ENV_HINT}</p></div>`;
    }
    if (!canStore) {
      return `<div class="control secret" data-secret="${esc(name)}" data-state="locked"><span class="label">${esc(label)}</span>` +
        `<p class="hint">Tessera has no key to store credentials with, so this can only be set in the environment of the service.</p></div>`;
    }
    const input = `<input class="input" type="password" id="${id}" autocomplete="new-password" spellcheck="false"${hint ? ` aria-describedby="${id}-hint"` : ""}>`;
    const hintHTML = hint ? `<p class="hint" id="${id}-hint">${hint}</p>` : "";
    if (!st) {
      return `<div class="control secret" data-secret="${esc(name)}" data-state="unset"><label for="${id}">${esc(label)}</label>${input}${hintHTML}</div>`;
    }
    const envNote = st === "both" ? `<p class="hint">This replaces a value set in the environment. Clear it to go back to that one.</p>` : "";
    return `<div class="control secret" data-secret="${esc(name)}" data-state="set"${st === "both" ? ' data-env="1"' : ""}>` +
      `<label for="${id}">${esc(label)}</label>` +
      `<p class="secret-state"><span class="secret-word">Set</span> <button type="button" class="button quiet" data-secret-act="replace" aria-controls="${id}">Replace</button>` +
      `<button type="button" class="button quiet" data-secret-act="clear">Clear</button></p>` +
      `<div class="secret-new hidden">${input}</div>${hintHTML}${envNote}</div>`;
  }

  // secretWords is what a secret field says in each state, for app.js.
  const SECRET_WORDS = {
    set: "Set",
    clear: "Will be cleared when you save.",
    clearEnv: "Will be cleared when you save. The value set in the environment then applies.",
  };

  const saveRow = (id, label) =>
    `<div class="set-actions"><button type="submit" class="button primary" id="${id}">${esc(label)}</button></div>`;
  const testRow = (id, label) =>
    `<div class="set-test"><button type="button" class="button" id="${id}">${esc(label)}</button><p class="set-result" id="${id}-result" role="status" aria-live="polite"></p></div>`;

  // ── appearance ──

  const APPEARANCE = {
    appearance: { legend: "Theme", choices: [["light", "Light", ""], ["dark", "Dark", ""], ["system", "System", "Follows your device, and switches when it does."]] },
    text_size: { legend: "Text size", choices: [["default", "Default", ""], ["large", "Large", "Two points larger everywhere. The mosaic's tiles stay the same size."]] },
    density: { legend: "Density", choices: [["comfortable", "Comfortable", ""], ["compact", "Compact", "Tighter rows in lists and the ledger, for large networks."]] },
  };

  function appearanceHTML(prefs) {
    const p = prefs || {};
    const group = (k) => `<fieldset class="set-radios" data-pref="${k}"><legend>${APPEARANCE[k].legend}</legend>` +
      APPEARANCE[k].choices.map(([v, l, h]) => `<label class="check" for="ap-${k}-${v}"><input type="radio" id="ap-${k}-${v}" name="ap-${k}" value="${v}"${p[k] === v ? " checked" : ""}>` +
        `<span>${esc(l)}${h ? ` <span class="hint">${esc(h)}</span>` : ""}</span></label>`).join("") + `</fieldset>`;
    return `<p class="set-intro">Yours alone. A change takes effect at once and follows you to any browser you sign in from.</p>` +
      group("appearance") + group("text_size") + group("density");
  }

  function prefSaid(k, v) {
    const c = APPEARANCE[k] && APPEARANCE[k].choices.find((x) => x[0] === v);
    return c ? `${APPEARANCE[k].legend} set to ${c[1].toLowerCase()}.` : "";
  }

  // ── your account ──

  function accountHTML(username, role, twoStep) {
    return `<p class="set-intro">Signed in as <b>${esc(username)}</b>, ${esc(roleName(role).toLowerCase())}. ${esc(ROLES[role] ? ROLES[role].what : "")}</p>` +
      `<form id="st-password" class="set-form" novalidate><h3>Change your password</h3>` +
      field("pw-cur", "Current password", "", { type: "password", autocomplete: "current-password" }) +
      field("pw-new", "New password", "", { type: "password", autocomplete: "new-password", hint: "At least 8 characters." }) +
      field("pw-again", "New password again", "", { type: "password", autocomplete: "new-password" }) +
      `<p class="set-error" id="pw-error" role="alert"></p>` + saveRow("pw-save", "Change password") + `</form>` +
      `<section class="set-form" aria-labelledby="so-h"><h3 id="so-h">Other sessions</h3>` +
      `<p class="hint" id="so-hint">Signed in on another device or browser you no longer use? Sign it out here. This session stays signed in. Changing your password does this too.</p>` +
      `<div class="set-actions"><button type="button" class="button" id="so-go" aria-describedby="so-hint">Sign out everywhere else</button></div>` +
      `<p class="set-result" id="so-result" role="status" aria-live="polite"></p></section>` +
      (twoStep ? twoStepHTML(twoStep, role) : "");
  }

  // ── two-step sign-in (2.1.0) ──
  //
  // A six-digit code from an authenticator app, or a single-use recovery
  // code, after the password. Required for administrators. These helpers
  // serve both the sign-in cards in index.html and Your account.

  // codeKind tells an authenticator code from a recovery code by its shape,
  // ignoring spaces and dashes: "app", "recovery", or "" for neither.
  function codeKind(value) {
    const v = String(value || "").replace(/[\s-]/g, "");
    if (/^\d{6}$/.test(v)) return "app";
    if (/^[0-9a-z]{16}$/i.test(v)) return "recovery";
    return "";
  }

  // groupKey spaces a key in fours, the way it is easiest to type into an
  // app by hand. Apps ignore the spaces.
  const groupKey = (key) => String(key || "").replace(/(.{4})(?=.)/g, "$1 ");

  // stepSaid is what to tell someone whose code was refused, by the reason
  // the server gave. A wrong code says what most often causes one.
  function stepSaid(reason, status) {
    if (status === 429) return "Too many tries. Wait a minute, then try again.";
    switch (reason) {
      case "expired": return "That sign-in took too long or had too many tries. Enter your password again.";
      case "bad_code": return "That code is not right. Use the newest code the app shows for Tessera, and check that your phone's clock is set automatically.";
      case "recovery_only": return "This server cannot check codes from your app. Enter one of your recovery codes instead.";
      case "bad_proof": return "The password or code is not right. Try again.";
      case "two_step_unreadable": return "This server cannot read your two-step sign-in setup, and you have no recovery codes left. Ask an administrator to reset it.";
      default: return "";
    }
  }

  // recoveryCodesHTML lists new recovery codes once, with a way to copy them.
  // prefix keeps the ids apart between the sign-in card and Your account.
  function recoveryCodesHTML(codes, prefix) {
    const p = prefix || "rc";
    return `<ul class="rc-list" id="${p}-list" aria-label="Recovery codes">${(codes || []).map((c) => `<li><code>${esc(c)}</code></li>`).join("")}</ul>` +
      `<div class="set-copy"><button type="button" class="button" id="${p}-copy">Copy the codes</button></div>` +
      `<p class="set-result" id="${p}-copy-result" role="status" aria-live="polite"></p>`;
  }

  // recoveryCodesText is what Copy puts on the clipboard.
  const recoveryCodesText = (codes, username) =>
    `Tessera recovery codes for ${username}. Each works once.\n` + (codes || []).join("\n") + "\n";

  // enrollHTML is the QR code, the key for typing in, and the field for the
  // first code. qrSVG comes from the server, drawn there from the module grid.
  function enrollHTML(e, prefix) {
    const p = prefix || "en";
    return `<ol class="enroll-steps">` +
      `<li><p>In your authenticator app, add an account and scan this code. Microsoft Authenticator, Google Authenticator and other standard apps work.</p><div class="qr" id="${p}-qr">${e.qr_svg || ""}</div></li>` +
      `<li><p id="${p}-key-label">Cannot scan it? Choose to enter a key, and type this one. It is time-based.</p>` +
      `<p class="enroll-key"><code id="${p}-key">${esc(groupKey(e.secret))}</code> <button type="button" class="button quiet" id="${p}-key-copy">Copy the key</button></p>` +
      `<p class="set-result" id="${p}-key-result" role="status" aria-live="polite"></p></li>` +
      `<li>` + field(`${p}-code`, "The 6-digit code the app shows", "", { autocomplete: "one-time-code", inputmode: "numeric", hint: "Codes change every 30 seconds. Any current one works." }) + `</li>` +
      `</ol>`;
  }

  // twoStepHTML is the Your account section for two-step sign-in.
  function twoStepHTML(st, role) {
    const s = st || {};
    const admin = role === "admin";
    const head = `<section class="set-form" id="ts-section" aria-labelledby="ts-h"><h3 id="ts-h">Two-step sign-in</h3>`;
    const proof = (id, label) => field(id, "Current password", "", { type: "password", autocomplete: "current-password", hint: label });
    // While it is on, changes ask for the second factor, not the password:
    // a password and an open session are not enough to remove it.
    const secondFactor = (id, label) => field(id, "Code from your app, or a recovery code", "", { autocomplete: "one-time-code", hint: label });
    if (!s.enabled) {
      return head +
        `<p>${admin ? "Required for administrators, and not set up yet." : "Off."} With two-step sign-in, you sign in with your password and a 6-digit code from an authenticator app on your phone, such as Microsoft Authenticator or Google Authenticator. Someone who learns your password still cannot sign in.</p>` +
        `<div class="set-actions"><button type="button" class="button primary" id="ts-on" aria-expanded="false" aria-controls="ts-on-form">Turn on two-step sign-in</button></div>` +
        `<form class="ko-form hidden" id="ts-on-form" novalidate>` + proof("ts-on-pass", "To make sure it is you.") +
        `<p class="ko-error" id="ts-on-error" role="alert"></p><div class="actions"><button type="submit" class="button primary">Continue</button><button type="button" class="button quiet" data-ts-cancel>Cancel</button></div></form>` +
        `<div id="ts-enroll"></div></section>`;
    }
    const left = Number(s.recovery_codes_left || 0);
    const leftWords = left === 0
      ? "You have no recovery codes left. Make new ones now, in case you lose your phone."
      : `${plural(left, "recovery code", "recovery codes")} left.${left <= 3 ? " Make new ones soon." : ""}`;
    return head +
      `<p>On. You sign in with your password and a code from your authenticator app.${admin ? " It is required for administrators, so it cannot be turned off; you can move it to a new app." : ""}</p>` +
      (s.unreadable ? `<p class="set-warn" role="note">This server cannot read your authenticator setup. It was probably restored from another server's backup. Set up your app again below.</p>` : "") +
      `<p class="hint" id="ts-left">${esc(leftWords)}</p>` +
      `<div class="set-actions">` +
      `<button type="button" class="button" data-ts-open="ts-new-form" aria-expanded="false" aria-controls="ts-new-form">Set up a new app</button>` +
      `<button type="button" class="button" data-ts-open="ts-rc-form" aria-expanded="false" aria-controls="ts-rc-form">Make new recovery codes</button>` +
      (admin ? "" : `<button type="button" class="button danger" data-ts-open="ts-off-form" aria-expanded="false" aria-controls="ts-off-form">Turn off</button>`) +
      `</div>` +
      `<form class="ko-form hidden" id="ts-new-form" novalidate><h4>Set up a new app</h4>` + secondFactor("ts-new-code", "Your current app keeps working until the new one is confirmed. Lost your phone? Use a recovery code.") +
      `<p class="ko-error" role="alert"></p><div class="actions"><button type="submit" class="button primary">Continue</button><button type="button" class="button quiet" data-ts-cancel>Cancel</button></div></form>` +
      `<form class="ko-form hidden" id="ts-rc-form" novalidate><h4>Make new recovery codes</h4>` +
      field("ts-rc-code", "Code from your app", "", { autocomplete: "one-time-code", inputmode: "numeric", hint: "Your old recovery codes stop working." }) +
      `<p class="ko-error" role="alert"></p><div class="actions"><button type="submit" class="button primary">Make new codes</button><button type="button" class="button quiet" data-ts-cancel>Cancel</button></div></form>` +
      (admin ? "" : `<form class="ko-form hidden" id="ts-off-form" novalidate><h4>Turn off two-step sign-in</h4>` + secondFactor("ts-off-code", "You then sign in with your password alone. Your other sessions are signed out.") +
        `<p class="ko-error" role="alert"></p><div class="actions"><button type="submit" class="button danger">Turn off</button><button type="button" class="button quiet" data-ts-cancel>Cancel</button></div></form>`) +
      `<div id="ts-enroll"></div></section>`;
  }

  // twoStepMadeHTML shows new recovery codes once, in Your account.
  function twoStepMadeHTML(codes, title) {
    return `<div class="set-made" role="region" aria-labelledby="ts-made-h" tabindex="-1">` +
      `<h4 id="ts-made-h">${esc(title)}</h4>` +
      `<p>Each code signs you in once if you lose your phone. Tessera keeps only a fingerprint of them and cannot show them again. Keep them somewhere safe that is not this device.</p>` +
      recoveryCodesHTML(codes, "ts-rc") +
      `<div class="set-actions"><button type="button" class="button primary" id="ts-made-done">I have saved them</button></div></div>`;
  }

  // userTwoStepWords is the Users list's line about an account's two-step
  // sign-in.
  function userTwoStepWords(u) {
    const state = u.two_step_state || (u.two_step ? "on" : "off");
    if (state === "unreadable") return "Two-step sign-in is set up, but this server cannot read it. Reset it so they can set it up again.";
    if (state === "on") return "Two-step sign-in on.";
    return u.role === "admin" ? "Two-step sign-in not set up yet; required at the next sign-in." : "Two-step sign-in off.";
  }

  const PASSWORD_SAID = "Password changed. Any other sessions of yours were signed out; this one stays signed in.";
  const OTHERS_SAID = "Signed out everywhere else. This session stays signed in.";

  // ── scanning ──

  // ranges splits what an operator typed into ranges: one per line, or
  // separated by commas or spaces.
  const ranges = (text) => String(text || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);

  // rangeBits returns the prefix length of an IPv4 range (an address alone is
  // a /32), or -1 when it is not one.
  function rangeBits(r) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(String(r).trim());
    if (!m) return -1;
    if ([m[1], m[2], m[3], m[4]].some((o) => Number(o) > 255)) return -1;
    const bits = m[5] === undefined ? 32 : Number(m[5]);
    return bits > 32 ? -1 : bits;
  }

  // usable is how many addresses in a range the sweep probes: all but the
  // network and broadcast addresses, except in a /31 or /32.
  function usable(bits) {
    if (bits < 0) return 0;
    if (bits >= 31) return 2 ** (32 - bits);
    return 2 ** (32 - bits) - 2;
  }

  // The server's limits, mirrored for warnings while typing. The server
  // checks again when the form is saved.
  const BROAD_BITS = 22;
  const WIDEST_BITS = 16;

  // scanCheck describes typed ranges: how many addresses, which are wide
  // (and new), and which cannot be swept. previous is the list in effect.
  function scanCheck(text, previous) {
    const had = new Set((previous || []).map((p) => String(p).trim()));
    const out = { ranges: [], addresses: 0, wide: [], bad: [], tooWide: [], v6: [] };
    for (const r of ranges(text)) {
      // A saved range the sweep cannot use is reported once, in the saved
      // warnings above (savedWarningsHTML); only new ones are warned here.
      if (r.includes(":")) { if (!had.has(r)) out.v6.push(r); continue; }
      const bits = rangeBits(r);
      if (bits < 0) { if (!had.has(r)) out.bad.push(r); continue; }
      if (bits < WIDEST_BITS) { if (!had.has(r)) out.tooWide.push(r); continue; }
      out.ranges.push(r);
      out.addresses += usable(bits);
      const canon = r.includes("/") ? r : r + "/32";
      if (bits < BROAD_BITS && !had.has(canon)) out.wide.push({ range: r, addresses: usable(bits) });
    }
    return out;
  }

  const intervalWords = (m) => (m % 60 === 0 && m >= 60 ? plural(m / 60, "hour", "hours") : plural(m, "minute", "minutes"));

  // scanSentence says what the sweep will do, in one sentence.
  function scanSentence(enabled, check, minutes) {
    if (!enabled) return "Scanning is off. Tessera sends nothing to the network on its own and learns only from the sources you connect.";
    if (!check.ranges.length) return "Add at least one range, or turn scanning off.";
    return `Every ${intervalWords(minutes || 15)}, Tessera sends gentle, rate-limited probes to ${plural(check.addresses, "address", "addresses")} in ${plural(check.ranges.length, "range", "ranges")}, except what you keep out with exclusions.`;
  }

  // scanWarnings are the plain-language warnings under the ranges box.
  function scanWarnings(check) {
    const w = [];
    if (check.bad.length) w.push(`${check.bad.join(", ")} ${check.bad.length === 1 ? "is not a range" : "are not ranges"}. Write each as an address and prefix length, such as 192.0.2.0/24.`);
    if (check.v6.length) w.push(`${check.v6.join(", ")} ${check.v6.length === 1 ? "is an IPv6 range" : "are IPv6 ranges"}. Tessera sweeps IPv4 only, so remove ${check.v6.length === 1 ? "it" : "them"}.`);
    if (check.tooWide.length) w.push(`${check.tooWide.join(", ")} ${check.tooWide.length === 1 ? "is" : "are"} wider than a /16, the most Tessera sweeps. Split it into /16 ranges or narrower.`);
    for (const x of check.wide) w.push(`${x.range} is ${num(x.addresses)} addresses, far more than most home or office networks. Check that it is the range you mean; Tessera asks again before it saves.`);
    if (check.addresses > 65536) w.push(`These ranges add up to ${num(check.addresses)} addresses; Tessera sweeps at most 65,536.`);
    return w;
  }

  const INTERVALS = [5, 10, 15, 30, 60, 120, 240];

  // Probe options, grouped by what they need. Each says what it learns.
  const TECHNIQUES = {
    active: [
      ["disc_active_icmp", "Ping", "Whether an address answers."],
      ["disc_active_tcp", "TCP connection scan", "Which of the TCP ports below are open."],
      ["disc_active_udp", "UDP service scan", "The UDP ports below, if any."],
      ["disc_active_banners", "Service banners", "What an open port says it is."],
      ["disc_active_reverse_dns", "Reverse DNS", "Names from PTR records."],
      ["disc_active_arp_table", "This server's ARP table", "Hardware addresses the server has already seen."],
      ["disc_active_snmp", "SNMP", "System name and description, with the community strings under Sources."],
      ["disc_active_mdns", "mDNS query", "Service types and models from streaming boxes, speakers and cameras."],
      ["disc_active_media", "Media device identity", "The exact model from AirPlay and Cast. Needs the mDNS query."],
      ["disc_active_ntlm", "Windows identity", "Release and build from the SMB or RDP greeting. Sends no credentials."],
      ["disc_active_proxmox", "Proxmox VE login page", "Hypervisor identity and version. Signs in to nothing."],
      ["disc_active_esphome", "ESPHome", "Device name and sensors. Needs the mDNS query."],
      ["disc_active_identity", "Identity without a hardware address", "SSH host keys, self-signed certificates and UPnP identifiers, to recognize routed devices. Sends no credentials."],
      ["disc_tcp_behavioral", "TCP behavior", "Operating system and firewall hints from how closed ports answer. Weak evidence."],
      ["disc_thorough_wake", "Thorough wake", "An extra pass for devices that sleep. Slower."],
    ],
    passive: [
      ["disc_passive_arp", "ARP and neighbor discovery", "Which hardware address holds which IP address."],
      ["disc_passive_dhcp", "DHCP", "Names and device fingerprints from address requests."],
      ["disc_passive_mdns", "mDNS", "Names and services devices announce."],
      ["disc_passive_ssdp", "SSDP and UPnP", "Device kinds and operating systems."],
      ["disc_passive_netbios", "NetBIOS", "Windows computer names."],
    ],
  };

  const techOn = (e, k) => (k === "disc_active_identity" ? e[k] !== false : !!e[k]);

  // savedWarningsHTML lists saved scan values the sweep cannot use, as the
  // server reports them (scan_warnings). They were saved before a rule
  // existed; they are kept and never block a save until they are changed.
  function savedWarningsHTML(list) {
    if (!list || !list.length) return "";
    return `<div class="set-saved-warn" role="note" aria-labelledby="scan-saved-h"><p id="scan-saved-h"><b>Saved settings to fix.</b> ` +
      `These were saved before Tessera checked them. They stay as they are and do not stop you saving other changes.</p>` +
      `<ul class="set-warn">${list.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></div>`;
  }

  function scanningHTML(e, opts) {
    const o = opts || {};
    const minutes = e.active_probe_interval_minutes || 15;
    const ivals = INTERVALS.includes(minutes) ? INTERVALS : INTERVALS.concat([minutes]).sort((a, b) => a - b);
    const chk = scanCheck(lines(e.active_probe_subnets), e.active_probe_subnets);
    const suggestions = (o.networks || []).filter((n) => !(e.active_probe_subnets || []).includes(n.cidr));
    const sugg = suggestions.length
      ? `<div class="set-suggest"><p class="hint" id="scan-sugg-h">This server has an address on:</p><ul aria-labelledby="scan-sugg-h">${suggestions.map((n) =>
        `<li><button type="button" class="button quiet" data-add-range="${esc(n.cidr)}">Add ${esc(n.cidr)}</button> <span class="hint">on ${esc(n.interface)}, ${plural(n.addresses, "address", "addresses")}</span></li>`).join("")}</ul></div>`
      : "";
    const tech = (k) => `<fieldset class="set-checks"><legend>${k === "active" ? "What the sweep asks each address" : "What listening to traffic reads"}</legend>` +
      (k === "passive" ? `<p class="hint">Only when listening to traffic is on.</p>` : "") +
      TECHNIQUES[k].map(([id, l, h]) => check(id, l, techOn(e, id), h)).join("") + `</fieldset>`;
    return `<form id="st-form" class="set-form" novalidate>` +
      `<p class="set-intro">Tessera probes only the ranges listed here, and only while scanning is on. To keep a device or a range out of the sweep, <a href="#exclusions">add an exclusion</a>.</p>` +
      check("active_probe_enabled", "Scan these ranges", e.active_probe_enabled) +
      field("scan-ranges", "Ranges to scan", lines(e.active_probe_subnets), {
        multiline: true, rows: 4, placeholder: "For example, 192.0.2.0/24",
        hint: "One per line, as an address and prefix length. A single address is a range of one.",
      }) + sugg + savedWarningsHTML(o.savedWarnings) +
      `<ul class="set-warn" id="scan-warn" aria-live="polite">${scanWarnings(chk).map((w) => `<li>${esc(w)}</li>`).join("")}</ul>` +
      select("scan-interval", "How often", minutes, ivals.map((m) => [m, "Every " + intervalWords(m)])) +
      `<p class="set-sentence" id="scan-sentence">${esc(scanSentence(e.active_probe_enabled, chk, minutes))}</p>` +
      `<details class="set-more"><summary>Probe options</summary>` +
      field("scan-tcp", "TCP ports", (e.active_probe_tcp_ports || []).join(", "), {
        inputmode: "numeric",
        hint: "Separated by commas. Leave empty for the default list. An identity probe runs only on a port this scan found open, so removing 445, 3389, 8006, 7000, 49152 or 62078 turns off the probe that needs it.",
      }) +
      field("scan-udp", "UDP ports", (e.active_probe_udp_ports || []).join(", "), { inputmode: "numeric", hint: "Separated by commas. Leave empty to skip the UDP scan." }) +
      field("scan-iface", "Network interface", e.active_probe_interface, { hint: "The interface probes leave from. Leave empty for the one with the default route." }) +
      tech("active") +
      check("sensor_enabled", "Listen to traffic", e.sensor_enabled, "Reads ARP, DHCP, mDNS and other broadcasts on this server's network. Needs a build with packet capture and a capture source in the configuration file.") +
      tech("passive") +
      `</details>` +
      `<p class="set-error" id="st-error" role="alert"></p>` + saveRow("st-save", "Save scanning") + `</form>`;
  }

  // ── sources ──

  const PROXMOX_SLOTS = 5;

  function proxmoxSlot(i, inst, flags, canStore) {
    const x = inst || {};
    const mode = x.auth_mode === "password" ? "password" : "token";
    const hidden = i > 0 && !x.base_url;
    return `<fieldset class="set-slot${hidden ? " hidden" : ""}" data-px="${i}"><legend>${i === 0 ? "Proxmox VE server" : `Proxmox VE server ${i + 1}`}</legend>` +
      field(`px-name-${i}`, "Label", x.name, { hint: i === 0 ? "Optional. Helps tell servers apart." : "" }) +
      field(`px-url-${i}`, "Address", x.base_url, { placeholder: "For example, https://192.0.2.20:8006", inputmode: "url" }) +
      check(`px-verify-${i}`, "Check the server's certificate", x.verify_tls, "Leave off for the self-signed certificate Proxmox VE ships with.") +
      select(`px-auth-${i}`, "Sign in with", mode, [["token", "An API token"], ["password", "A user name and password"]]) +
      `<div class="px-token${mode === "password" ? " hidden" : ""}">` +
      secretHTML(`proxmox_tokens.${i}`, "API token", (flags.proxmox_tokens_set || [])[i], canStore, "As user@realm!tokenid=secret. A read-only token with the PVEAuditor role on / is enough.") + `</div>` +
      `<div class="px-password${mode === "token" ? " hidden" : ""}">` +
      field(`px-user-${i}`, "User name", x.username, { placeholder: "For example, monitor@pve", hint: "As user@realm." }) +
      secretHTML(`proxmox_passwords.${i}`, "Password", (flags.proxmox_passwords_set || [])[i], canStore) + `</div>` +
      testRow(`px-test-${i}`, "Test connection") + `</fieldset>`;
  }

  function sourcesHTML(e, flags, canStore) {
    const f = flags || {};
    const px = e.proxmox_instances || [];
    const group = (id, title, body) => `<section class="set-group" id="src-${id}" aria-labelledby="src-${id}-h"><h3 id="src-${id}-h">${esc(title)}</h3>${body}</section>`;
    return `<form id="st-form" class="set-form" novalidate>` +
      `<p class="set-intro">Where Tessera reads devices from besides its own sweep. Credentials are stored encrypted and never shown again; a blank field when you test means the saved one. <a href="#sources">See how each source is doing</a>.</p>` +
      group("unifi", "UniFi controller",
        check("unifi_enabled", "Read the UniFi controller", e.unifi_enabled) +
        field("unifi-url", "Address", e.unifi_base_url, { placeholder: "For example, https://192.0.2.1", inputmode: "url" }) +
        field("unifi-prefix", "Path prefix", e.unifi_path_prefix, { hint: "/proxy/network on a UniFi OS console; empty for a self-hosted controller on port 8443." }) +
        field("unifi-site", "Site", e.unifi_site) +
        check("unifi_verify_tls", "Check the controller's certificate", e.unifi_verify_tls) +
        secretHTML("unifi_username", "User name", f.unifi_username_set, canStore, "A local account on the controller. A cloud account with two-step sign-in does not work.") +
        secretHTML("unifi_password", "Password", f.unifi_password_set, canStore) +
        secretHTML("unifi_api_key", "API key", f.unifi_api_key_set, canStore, "Instead of a user name and password, on controllers that offer one.") +
        testRow("unifi-test", "Test connection") +
        check("unifi_device_list", "Download Ubiquiti's device list", e.unifi_device_list,
          "Off by default. When on, Tessera downloads Ubiquiti's public device list from static.ui.com to this server, at most once a week, for UniFi product names and port counts. The list is Ubiquiti's, and using it is subject to Ubiquiti's terms. It connects directly, not through a proxy. When off, names and port counts come from your controller alone, and any downloaded copy is removed. Takes effect after a restart.")) +
      group("proxmox", "Proxmox VE",
        check("proxmox_enabled", "Read Proxmox VE", e.proxmox_enabled, "Virtual machines and containers, with their addresses.") +
        Array.from({ length: PROXMOX_SLOTS }, (_, i) => proxmoxSlot(i, px[i], f, canStore)).join("") +
        `<button type="button" class="button quiet" id="px-add">Add another Proxmox VE server</button>`) +
      group("dns", "DNS",
        check("dns_enabled", "Read names from DNS", e.dns_enabled) +
        field("dns-files", "Files on this server", lines(e.dns_hosts_files), { multiline: true, rows: 2, placeholder: "For example, /etc/hosts", hint: "One path per line: hosts files, dnsmasq extra hosts, or Unbound local-data." }) +
        select("dns-type", "DNS server", e.dns_server_type || "", [["", "None, files only"], ["adguard", "AdGuard Home"], ["pihole", "Pi-hole 6"], ["technitium", "Technitium"]]) +
        field("dns-url", "Server address", e.dns_server_url, { placeholder: "For example, http://192.0.2.53", inputmode: "url" }) +
        field("dns-user", "User name", e.dns_server_user, { hint: "AdGuard Home only." }) +
        secretHTML("dns_server_token", "Password or API token", f.dns_server_token_set, canStore) +
        testRow("dns-test", "Test connection")) +
      group("dhcp", "DHCP leases",
        check("dhcp_enabled", "Read DHCP lease files", e.dhcp_enabled) +
        field("dhcp-files", "Lease files on this server", lines(e.dhcp_lease_files), { multiline: true, rows: 2, placeholder: "For example, /var/lib/misc/dnsmasq.leases", hint: "One path per line, in the dnsmasq format. There is no test: after a restart, Sources says whether each file could be read." })) +
      group("snmp", "SNMP",
        field("snmp-communities", "Community strings", lines(e.snmp_communities), { multiline: true, rows: 2, hint: "One per line, tried in order. They are shown here because they are not secret on most networks." }) +
        field("snmp-ip", "Device to test against", "", { placeholder: "For example, 192.0.2.2", inputmode: "decimal" }) +
        testRow("snmp-test", "Test SNMP")) +
      group("lookup", "Device lookup",
        check("fingerbank_enabled", "Look devices up by their DHCP fingerprint", e.fingerbank_enabled, "Sends DHCP fingerprints, not addresses or names, to Fingerbank.") +
        select("lookup-mode", "Where to look", e.fingerbank_mode || "api", [["api", "Fingerbank online"], ["local_db", "A local copy of the database"], ["off", "Nowhere"]]) +
        secretHTML("fingerbank_key", "API key", f.fingerbank_key_set, canStore) +
        testRow("lookup-test", "Test API key")) +
      `<p class="set-error" id="st-error" role="alert"></p>` + saveRow("st-save", "Save sources") + `</form>`;
  }

  // testSaid turns a connection test's answer into a sentence.
  function testSaid(r) {
    if (!r) return "";
    if (r.ok) return `Connected. ${r.detail ? r.detail.charAt(0).toUpperCase() + r.detail.slice(1) + "." : ""}`.trim();
    return `Could not connect: ${String(r.error || "no answer").replace(/\.$/, "")}. Check the address and credentials, then test again.`;
  }

  // ── notifications ──

  const ALERT_EVENTS = [
    ["alert_new_device", "A new device appears"],
    ["alert_offline", "A device goes offline"],
    ["alert_online", "A device comes back"],
    ["alert_ip_changed", "A device moves to another address"],
    ["alert_conflict", "Sources disagree about a device"],
    ["alert_risky_service", "A risky service appears"],
  ];

  function notificationsHTML(e, flags, canStore) {
    return `<form id="st-form" class="set-form" novalidate>` +
      `<p class="set-intro">Tessera can post to a webhook when the network changes. The first check after you turn this on learns what is already there, so it does not send a flood.</p>` +
      check("alerts_enabled", "Send notifications", e.alerts_enabled) +
      select("alert-kind", "Send to", e.alerts_kind || "webhook", [["webhook", "A webhook (JSON)"], ["slack", "Slack"], ["discord", "Discord"], ["ntfy", "ntfy"]]) +
      secretHTML("alert_url", "Webhook address", (flags || {}).alert_url_set, canStore, "Slack and Discord: the channel's incoming webhook. ntfy: the topic's address. A webhook: anything that accepts a JSON POST.") +
      `<fieldset class="set-checks"><legend>When</legend>${ALERT_EVENTS.map(([k, l]) => check(k, l, e[k])).join("")}</fieldset>` +
      testRow("alert-test", "Send a test notification") +
      `<p class="set-error" id="st-error" role="alert"></p>` + saveRow("st-save", "Save notifications") + `</form>`;
  }

  // ── users ──

  const adminCount = (users) => (users || []).filter((u) => u.role === "admin").length;

  // userLimits says what may change on one account, and why not.
  function userLimits(u, users, me) {
    const lastAdmin = u.role === "admin" && adminCount(users) <= 1;
    const self = u.username === me;
    return {
      self,
      lastAdmin,
      canChangeRole: !lastAdmin,
      canRemove: !lastAdmin && !self,
      why: lastAdmin
        ? "The only administrator can be neither removed nor given another role. Make someone else an administrator first."
        : self ? "You cannot remove your own account. Another administrator can." : "",
    };
  }

  function userHTML(u, users, me, when) {
    const L = userLimits(u, users, me);
    const id = u.id;
    return `<li class="ko set-user" id="user-${id}" tabindex="-1" data-id="${id}" data-name="${esc(u.username)}" data-role="${esc(u.role)}">` +
      `<h3>${esc(u.username)}${L.self ? ' <span class="ko-kind">you</span>' : ""} <span class="ko-kind">${esc(roleName(u.role))}</span></h3>` +
      `<p class="ko-meta">Added ${timeHTML(u.created_at, when)}. ${esc(userTwoStepWords(u))}</p>` +
      (L.why ? `<p class="ko-meta">${esc(L.why)}</p>` : "") +
      `<div class="actions">` +
      (L.canChangeRole ? `<button type="button" class="button" data-user-act="role" aria-expanded="false" aria-controls="user-role-${id}">Change role</button>` : "") +
      `<button type="button" class="button" data-user-act="password" aria-expanded="false" aria-controls="user-pw-${id}">Reset password</button>` +
      (!L.self && (u.two_step || u.two_step_state === "unreadable") ? `<button type="button" class="button" data-user-act="two-step">Reset two-step sign-in</button>` : "") +
      (L.canRemove ? `<button type="button" class="button danger" data-user-act="remove">Remove</button>` : "") +
      `</div>` +
      (L.canChangeRole ? `<form class="ko-form hidden" id="user-role-${id}" data-form="role" novalidate><h4>Role for ${esc(u.username)}</h4>` +
        roleRadios(`role-${id}`, u.role, `user-role-${id}-r`) +
        (L.self ? `<p class="hint">If you give yourself another role, you lose Settings and are signed out.</p>` : `<p class="hint">${esc(u.username)} is signed out everywhere so the new role takes effect at once.</p>`) +
        `<p class="ko-error" role="alert"></p><div class="actions"><button type="submit" class="button primary">Change role</button><button type="button" class="button quiet" data-cancel>Cancel</button></div></form>` : "") +
      `<form class="ko-form hidden" id="user-pw-${id}" data-form="password" novalidate><h4>New password for ${esc(u.username)}</h4>` +
      field(`user-pw-${id}-new`, "New password", "", { type: "password", autocomplete: "new-password", hint: `At least 8 characters. ${L.self ? "You are signed out everywhere and sign" : esc(u.username) + " is signed out everywhere and signs"} in again with it.` }) +
      `<p class="ko-error" role="alert"></p><div class="actions"><button type="submit" class="button primary">Reset password</button><button type="button" class="button quiet" data-cancel>Cancel</button></div></form>` +
      `</li>`;
  }

  function usersHTML(users, me, audit, opts) {
    const when = (opts && opts.when) || defaultWhen;
    const list = (users || []).slice().sort((a, b) => ROLE_ORDER.indexOf(b.role) - ROLE_ORDER.indexOf(a.role) || a.username.localeCompare(b.username));
    const auditRows = (audit || []).slice(0, 50);
    return `<p class="set-intro">Each person signs in with their own account. What each role can see and do:</p>` + rolesHTML() +
      `<div class="set-head"><h3>Accounts</h3><button type="button" class="button primary" id="user-add-btn" aria-expanded="false" aria-controls="user-add">Add a user</button></div>` +
      `<form class="ko-form hidden" id="user-add" novalidate><h4>Add a user</h4>` +
      field("nu-name", "User name", "", { autocomplete: "off" }) +
      field("nu-pass", "Password", "", { type: "password", autocomplete: "new-password", hint: "At least 8 characters. Give it to them privately; they can change it under Your account." }) +
      roleRadios("nu-role", "viewer", "nu-role") +
      `<p class="ko-error" id="nu-error" role="alert"></p><div class="actions"><button type="submit" class="button primary">Add the user</button><button type="button" class="button quiet" data-cancel>Cancel</button></div></form>` +
      `<p class="list-count">${plural(list.length, "account", "accounts")}, ${plural(adminCount(list), "administrator", "administrators")}.</p>` +
      `<ul class="ko-list" id="user-list">${list.map((u) => userHTML(u, list, me, when)).join("")}</ul>` +
      `<details class="set-more"><summary>Recent changes by people and tokens</summary>` +
      (auditRows.length
        ? `<div class="table-scroll"><table class="claims set-audit"><thead><tr><th scope="col">When</th><th scope="col">Who</th><th scope="col">What</th><th scope="col">Detail</th></tr></thead><tbody>` +
          auditRows.map((a) => `<tr><td>${timeHTML(a.at, when)}</td><td>${esc(a.username)}</td><td>${esc(a.action)}</td><td>${esc(a.detail || "")}</td></tr>`).join("") + `</tbody></table></div>`
        : `<p class="hint">Nothing yet. Changes to settings, users, tokens and devices are recorded here.</p>`) +
      `</details>`;
  }

  // ── API tokens ──

  function tokenState(t, now) {
    if (t.expires_at && Date.parse(t.expires_at) <= now) return "expired";
    return "active";
  }

  function tokenHTML(t, now, when) {
    const expired = tokenState(t, now) === "expired";
    const used = zeroTime(t.last_used_at) ? "Never used." : `Last used ${timeHTML(t.last_used_at, when)}.`;
    const ends = t.expires_at ? (expired ? `Expired ${timeHTML(t.expires_at, when)}; it no longer works.` : `Works until ${timeHTML(t.expires_at, when)}.`) : "Works until revoked.";
    return `<li class="ko set-token${expired ? " ko-expired" : ""}" id="token-${t.id}" tabindex="-1" data-id="${t.id}" data-name="${esc(t.name)}">` +
      `<h3>${esc(t.name)} <span class="ko-kind">${esc(roleName(t.role))}${expired ? ", expired" : ""}</span></h3>` +
      `<p class="ko-meta">Made ${timeHTML(t.created_at, when)}${t.created_by ? ` by ${esc(t.created_by)}` : ""}. ${used} ${ends}</p>` +
      `<div class="actions"><button type="button" class="button danger" data-token-act="revoke">Revoke</button></div></li>`;
  }

  const TOKEN_ENDS = [["", "Never"], ["7", "In 7 days"], ["30", "In 30 days"], ["90", "In 90 days"], ["365", "In a year"]];

  function tokensHTML(tokens, opts) {
    const now = (opts && opts.now) || Date.now();
    const when = (opts && opts.when) || defaultWhen;
    const list = tokens || [];
    return `<p class="set-intro">A token lets a script, dashboard or sync job use the API without a person's password. Send it as <code>Authorization: Bearer</code> followed by the token, use the stable <code>/api/v1</code> paths, and see <a href="/api/openapi.json">the API description</a>. A viewer token is read-only and enough for most uses.</p>` +
      `<div class="set-head"><h3>Tokens</h3><button type="button" class="button primary" id="token-add-btn" aria-expanded="false" aria-controls="token-add">Create a token</button></div>` +
      `<div id="token-made"></div>` +
      `<form class="ko-form hidden" id="token-add" novalidate><h4>Create a token</h4>` +
      field("tk-name", "Name", "", { hint: "What uses it, so you know what breaks if you revoke it." }) +
      roleRadios("tk-role", "viewer", "tk-role") +
      select("tk-ends", "Ends", "", TOKEN_ENDS) +
      `<p class="ko-error" id="tk-error" role="alert"></p><div class="actions"><button type="submit" class="button primary">Create the token</button><button type="button" class="button quiet" data-cancel>Cancel</button></div></form>` +
      (list.length
        ? `<p class="list-count">${plural(list.length, "token", "tokens")}.</p><ul class="ko-list" id="token-list">${list.map((t) => tokenHTML(t, now, when)).join("")}</ul>`
        : `<div class="ko-empty" id="token-list"><p>No tokens yet. Create one for each thing that reads Tessera, so you can revoke one without breaking the rest.</p></div>`);
  }

  // tokenMadeHTML shows a new token once, with a way to copy it.
  function tokenMadeHTML(t) {
    return `<div class="set-made" role="region" aria-labelledby="token-made-h" tabindex="-1">` +
      `<h4 id="token-made-h">Copy the token for ${esc(t.name)} now</h4>` +
      `<p>Tessera keeps only a fingerprint of it and cannot show it again. If it is lost, revoke it and create another.</p>` +
      `<div class="set-copy"><label class="sr-only" for="token-value">Token</label><input class="input" id="token-value" readonly value="${esc(t.token)}" spellcheck="false" autocomplete="off">` +
      `<button type="button" class="button" id="token-copy">Copy</button><button type="button" class="button quiet" id="token-done">Done</button></div>` +
      `<p class="set-result" id="token-copy-result" role="status" aria-live="polite"></p></div>`;
  }

  // ── backup and restore ──

  function backupHTML(restore, opts) {
    return restoreStatusHTML(restore, opts) +
      `<section class="set-group" aria-labelledby="bk-h"><h3 id="bk-h">Back up</h3>` +
      `<p>A backup is a copy of everything on this server: devices and their history, settings, users and API tokens. Stored credentials stay encrypted with this server's key, the file <code>secret.key</code> in the data directory (see About). Keep that file with the backup, or restore onto this server, or the credentials will need entering again. The backup holds password hashes and encrypted credentials, so store it as carefully as the server.</p>` +
      `<a class="button" href="/api/backup" download>Download a backup</a></section>` +
      `<section class="set-group" aria-labelledby="rs-h"><h3 id="rs-h">Restore</h3>` +
      `<form id="restore-form" novalidate>` +
      `<div class="control"><label for="restore-file">Backup file</label><input class="input" type="file" id="restore-file" accept=".db,.sqlite,application/octet-stream" aria-describedby="restore-hint">` +
      `<p class="hint" id="restore-hint">A file downloaded from Back up, from this version of Tessera or an earlier one.</p></div>` +
      `<p class="set-error" id="restore-error" role="alert"></p>` +
      `<div class="set-actions"><button type="submit" class="button">Restore from this file</button></div></form>` +
      `<div id="restore-confirm"></div></section>`;
  }

  // restoreStatusHTML is the outcome of the last restore attempt, which the
  // start that tried it recorded (GET /api/restore): what happened and what
  // to do next. A restore runs at a restart, so the page that sent the file
  // never sees the result; this is where it is shown. Empty when there is
  // nothing to report.
  function restoreStatusHTML(v, opts) {
    const when = (opts && opts.when) || defaultWhen;
    const st = v && v.status;
    const pending = !!(v && v.pending);
    if (!st) return "";
    const at = timeHTML(st.at, when);
    const box = (cls, title, body) =>
      `<section class="set-group restore-status ${cls}" id="restore-status" aria-labelledby="rst-status-h" tabindex="-1">` +
      `<h3 id="rst-status-h">${title}</h3>${body}</section>`;
    const detail = st.detail ? `<details><summary>Technical detail</summary><p class="set-detail"><code>${esc(st.detail)}</code></p></details>` : "";
    // A full disk can keep the start from saving the outcome; the server
    // then reports it from memory, until it restarts.
    const unsaved = st.unsaved ? `<p>Tessera could not save this result to disk, so it is shown only until Tessera restarts.</p>` : "";
    // Whether a staged file is still waiting is what the server sees now,
    // not what the last start recorded: it may have been removed by hand.
    const gone = `<p>The uploaded backup is no longer on the server, so nothing is waiting to be restored. To try again, upload it again below.</p>`;
    const cancel = pending ? `<div class="set-actions"><button type="button" class="button" id="rs-cancel">Cancel this restore</button></div><p class="set-result" id="rs-cancel-result" role="status" aria-live="polite"></p>` : "";
    switch (st.outcome) {
      case "restored":
        // The copy it replaced has gone since, usually because it was put
        // back by hand: the data is no longer known to be the backup's.
        if (st.superseded) {
          return box("ok", "Last restore: replaced since",
            `<p>A backup was restored ${at}. The copy of the data it replaced is no longer beside the database, so the data may have changed since: if that copy was put back, Tessera now runs on the data from before the restore.</p>` + unsaved);
        }
        return box("ok", "Last restore: done",
          (st.unrecorded
            ? `<p>The backup was restored, and the data in Tessera is now what it held. Tessera stopped before it recorded when, so the time shown, ${at}, is when it noticed.</p>`
            : `<p>Restored ${at}. The data in Tessera is now what the backup held.</p>`) +
          (st.repaired > 0 ? `<p>${esc(plural(st.repaired, "row", "rows"))} in the backup pointed at records that no longer existed and ${st.repaired === 1 ? "was" : "were"} cleaned up as it was restored.</p>` : "") +
          (st.previous ? `<p>The data it replaced is kept as <code>${esc(st.previous)}</code> until the next restore.</p>` : "") + unsaved);
      case "will_retry":
        if (!pending) {
          return box("failed", "Last restore: not applied",
            `<p>${esc(st.message)} Tried ${at}. The data in Tessera is unchanged.</p>` + gone + detail + unsaved);
        }
        return box("failed", "Last restore: not applied yet",
          `<p>${esc(st.message)} The data in Tessera is unchanged, and the backup is kept to try again (tried ${esc(plural(st.attempts || 1, "time", "times"))}, most recently ${at}).</p>` +
          `<p>${esc(st.next)}</p>` + detail + unsaved + cancel);
      case "rejected":
        return box("failed", "Last restore: not applied",
          `<p>${esc(st.message)} Tried ${at}. The data in Tessera is unchanged, and the uploaded file was deleted.</p>` +
          `<p>${esc(st.next)}</p>` + detail + unsaved);
      case "canceled":
        return box("ok", "Last restore: canceled", `<p>The waiting restore was canceled ${at}. The data in Tessera is unchanged.</p>`);
      case "staged":
        return pending ? box("failed", "A restore is waiting",
          `<p>A backup was uploaded ${at} and is applied when Tessera next starts.</p>` + cancel) :
          box("failed", "Last restore: not applied", `<p>A backup was uploaded ${at}.</p>` + gone);
    }
    return "";
  }

  const sizeWords = (n) => (n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GB" : n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");

  // restoreConfirmHTML names what will be replaced before anything is sent.
  function restoreConfirmHTML(name, bytes) {
    return `<div class="set-confirm" role="alertdialog" aria-labelledby="rc-h" aria-describedby="rc-what" tabindex="-1">` +
      `<h4 id="rc-h">Replace everything with ${esc(name)}?</h4>` +
      `<div id="rc-what"><p>Every device and its history, the settings, the users and the API tokens on this server are replaced with what is in ${esc(name)} (${esc(sizeWords(bytes))}).</p>` +
      `<p>Tessera restarts to do it. As it starts it checks the file and brings it up to date for this version; if the file cannot be used, the current data is kept. Either way the result is shown on this page when Tessera is back. The data it replaces is kept beside it as a file ending in <code>.prev</code>, until the next restore.</p>` +
      `<p>You will be signed out. Sign in again with an account from the backup.</p></div>` +
      `<div class="actions"><button type="button" class="button danger" id="rc-go">Replace everything and restart</button><button type="button" class="button quiet" id="rc-cancel">Cancel</button></div></div>`;
  }

  // ── server ──

  function serverHTML(e) {
    return `<form id="st-form" class="set-form" novalidate>` +
      field("srv-listen", "Listen address", e.api_listen_addr, { hint: "Address and port, such as 0.0.0.0:10404 for every interface or 127.0.0.1:10404 for this server only. You reach Tessera at the new address after a restart." }) +
      `<p class="hint">HTTPS is set in the configuration file, with <code>api.tls</code>.</p>` +
      check("forget_dormant_enabled", "Forget devices not seen for a while", e.forget_dormant_enabled, "A forgotten device loses its history and notes, and comes back as new if it reappears. Devices you added by hand are never forgotten this way.") +
      field("srv-forget-days", "Forget after this many days", String(e.forget_dormant_days || 30), { type: "number", inputmode: "numeric" }) +
      `<p class="set-error" id="st-error" role="alert"></p>` + saveRow("st-save", "Save server settings") + `</form>` +
      `<section class="set-group" aria-labelledby="rst-h"><h3 id="rst-h">Restart</h3><p>Settings take effect when Tessera restarts. It is back within a few seconds; nothing is lost.</p>` +
      `<button type="button" class="button" id="srv-restart">Restart Tessera</button></section>`;
  }

  // ── device icons ──

  function iconsHTML(icons) {
    const all = icons || [];
    const custom = all.filter((i) => i.source === "custom");
    return `<p class="set-intro">Tessera picks a device's icon from its vendor, operating system and kind, from ${plural(all.length - custom.length, "built-in icon", "built-in icons")}. Add your own here, then choose it for a device on its ledger.</p>` +
      (custom.length
        ? `<ul class="ko-list" id="icon-list">${custom.map((i) => `<li class="ko set-icon" data-icon="${esc(i.id)}"><span class="ic" aria-hidden="true" style="--i:url('${esc(i.url)}')"></span><b>${esc(i.id)}</b> <button type="button" class="button quiet" data-icon-act="remove" aria-label="Remove the icon ${esc(i.id)}">Remove</button></li>`).join("")}</ul>`
        : `<div class="ko-empty"><p>No icons of your own yet.</p></div>`) +
      `<form id="icon-add" class="set-form" novalidate><h3>Add an icon</h3>` +
      field("ic-id", "Name", "", { hint: "Lower case letters, digits and hyphens, such as media-server." }) +
      field("ic-svg", "SVG", "", { multiline: true, rows: 4, hint: "Paste the SVG markup. Use currentColor so the icon follows the theme." }) +
      `<p class="set-error" id="ic-error" role="alert"></p>` + saveRow("ic-save", "Add the icon") + `</form>`;
  }

  // ── about ──

  const REPO = "https://github.com/breed007/Tessera";

  function aboutHTML(v, s, isAdmin) {
    const ver = v && v.version ? `Tessera ${esc(v.version)}${v.build && v.build !== "dev" ? `, build ${esc(v.build)}` : ""}.` : "Tessera.";
    const where = isAdmin && s
      ? `<section class="set-group" aria-labelledby="ab-data-h"><h3 id="ab-data-h">Where the data is</h3>` +
        `<dl class="set-facts"><div><dt>Data directory</dt><dd><code>${esc(s.data_dir || "not known")}</code></dd></div>` +
        `<div><dt>Database</dt><dd><code>${esc(s.database || "not known")}</code></dd></div></dl>` +
        `<p class="hint">The data directory also holds <code>secret.key</code>, which encrypts stored credentials. Back it up with the database.</p></section>`
      : "";
    return `<p class="set-intro">${ver} Free software under the MIT License.</p>` +
      `<ul class="set-links"><li><a href="${REPO}/blob/main/LICENSE" rel="noopener">License</a></li>` +
      `<li><a href="${REPO}/blob/main/NOTICE.md" rel="noopener">Third-party notices</a></li>` +
      `<li><a href="fonts/OFL.txt">Atkinson Hyperlegible Next font license</a></li>` +
      `<li><a href="/api/openapi.json">API description</a></li></ul>` + where;
  }

  // ── restart ──

  function restartBannerHTML(pending) {
    if (!pending) return "";
    return `<div class="set-banner" role="status"><p>Saved. Some changes take effect when Tessera restarts.</p><button type="button" class="button" id="banner-restart">Restart now</button></div>`;
  }

  // ── first-run setup and the guided start ──

  // setupHint tells the operator where the one-time setup token is.
  const SETUP_TOKEN_HINT = "Tessera wrote a one-time token to its log and to the file setup-token in its data directory when it started. On a package install, run <code>sudo cat /var/lib/tessera/setup-token</code> on the server. It proves you can reach the server, and stops working once setup is done.";

  function welcomeHTML(networks) {
    const nets = networks || [];
    const choices = nets.length
      ? `<fieldset class="set-checks"><legend>Networks this server is on</legend>${nets.map((n, i) =>
        `<div class="set-check"><label class="check" for="wl-net-${i}"><input type="checkbox" id="wl-net-${i}" value="${esc(n.cidr)}" data-addresses="${n.addresses}">` +
        `<span>${esc(n.cidr)} <span class="hint">on ${esc(n.interface)}, ${plural(n.addresses, "address", "addresses")}</span></span></label></div>`).join("")}</fieldset>`
      : `<p class="hint">Tessera found no network on this server's interfaces that it could sweep. Type the ranges below.</p>`;
    return `<ol class="set-steps">` +
      `<li><section aria-labelledby="wl-scan-h"><h2 id="wl-scan-h">Which networks should Tessera scan?</h2>` +
      `<p>Nothing is scanned until you choose. Tessera sends gentle, rate-limited probes only to the ranges you confirm here, and you can change them any time under Settings, Scanning.</p>` +
      `<form id="wl-form" novalidate>${choices}` +
      field("wl-ranges", "Other ranges", "", { multiline: true, rows: 2, placeholder: "For example, 192.0.2.0/24", hint: "One per line, as an address and prefix length." }) +
      `<p class="set-sentence" id="wl-sentence" aria-live="polite">No networks chosen. Tessera will not scan.</p>` +
      `<p class="set-error" id="wl-error" role="alert"></p>` +
      `<div class="set-actions"><button type="submit" class="button primary" id="wl-scan">Scan the chosen networks</button></div></form></section></li>` +
      `<li><section aria-labelledby="wl-src-h"><h2 id="wl-src-h">Which sources should Tessera read?</h2>` +
      `<p>A controller or hypervisor lists its devices at once, with names; Tessera's own sweep cannot see everything they can. Connect any you have:</p>` +
      `<ul class="set-links">` +
      [["unifi", "A UniFi controller", "clients, network devices and networks"], ["proxmox", "Proxmox VE", "virtual machines and containers"], ["dns", "A DNS server or hosts files", "names"], ["dhcp", "DHCP lease files", "addresses handed out, with names"], ["snmp", "SNMP", "switches and printers that answer it"], ["lookup", "Device lookup", "device kinds from DHCP fingerprints"]]
        .map(([id, l, h]) => `<li><a href="#settings?section=sources&amp;to=${id}">${esc(l)}</a> <span class="hint">${esc(h)}</span></li>`).join("") +
      `</ul></section></li>` +
      `<li><section aria-labelledby="wl-done-h"><h2 id="wl-done-h">Start</h2>` +
      `<p id="wl-done-say">Scanning and sources start when Tessera restarts.</p>` +
      `<div class="set-actions"><button type="button" class="button primary" id="wl-restart">Restart and start</button><a class="button quiet" href="#network">Skip for now</a></div></section></li>` +
      `</ol>`;
  }

  // welcomeSentence says what the guided start's choice will do.
  function welcomeSentence(chosen, typed) {
    const chk = scanCheck(chosen.concat(ranges(typed)).join("\n"), chosen);
    if (!chk.ranges.length && !chk.bad.length && !chk.tooWide.length) return "No networks chosen. Tessera will not scan.";
    const warn = scanWarnings(chk);
    const say = chk.ranges.length ? `Tessera will probe ${plural(chk.addresses, "address", "addresses")} in ${plural(chk.ranges.length, "range", "ranges")} every 15 minutes.` : "";
    return [say].concat(warn).filter(Boolean).join(" ");
  }

  root.TesseraSettings = {
    SECTIONS, ROLES, ROLE_ORDER, APPEARANCE, TECHNIQUES, ALERT_EVENTS, INTERVALS, PROXMOX_SLOTS, BROAD_BITS, WIDEST_BITS,
    SECRET_WORDS, SETUP_TOKEN_HINT, TOKEN_ENDS,
    sectionsFor, sectionFor, navHTML, roleName, rolesHTML,
    secretHTML, secretStates, appearanceHTML, prefSaid, accountHTML, PASSWORD_SAID, OTHERS_SAID,
    codeKind, groupKey, stepSaid, recoveryCodesHTML, recoveryCodesText, enrollHTML, twoStepHTML, twoStepMadeHTML, userTwoStepWords,
    ranges, rangeBits, usable, scanCheck, scanSentence, scanWarnings, savedWarningsHTML, intervalWords, scanningHTML,
    sourcesHTML, testSaid, notificationsHTML,
    adminCount, userLimits, usersHTML, tokenState, tokensHTML, tokenMadeHTML,
    backupHTML, restoreStatusHTML, sizeWords, restoreConfirmHTML, serverHTML, iconsHTML, aboutHTML, restartBannerHTML,
    welcomeHTML, welcomeSentence,
  };
})(typeof window !== "undefined" ? window : globalThis);
