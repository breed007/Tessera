#!/usr/bin/env node
// Tessera accessibility audit: drives headless Chrome over the DevTools
// protocol through every screen, as an administrator and as a viewer, in both
// themes, at desktop, phone and 200% zoom widths, with large text and compact
// density, and reports what checks.js finds plus keyboard, focus, tile and
// color-vision measurements. No dependencies beyond Node 22 and Chrome.
//
//   node tools/a11y/audit.mjs --base http://127.0.0.1:18484 \
//     --admin-jar admin.jar --viewer-jar viewer.jar [--quick] [--out dir]
//
// The jars are curl cookie jars holding a tessera_session cookie. Run it only
// against a sandbox seeded with synthetic data (tools/a11y/sandbox.sh): it
// opens forms and dialogs, and it screenshots tiles. See
// docs/accessibility-2.0.md.
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const require_ = (await import("node:module")).createRequire(import.meta.url);
const A = require_(join(here, "checks.js")).TesseraAudit || globalThis.TesseraAudit;
const CHECKS = readFileSync(join(here, "checks.js"), "utf8");

// ── arguments ───────────────────────────────────────────────────────────────
const args = process.argv.slice(2);
const arg = (k, d) => { const i = args.indexOf("--" + k); return i < 0 ? d : args[i + 1]; };
const flag = (k) => args.includes("--" + k);
const BASE = (arg("base", "http://127.0.0.1:18484")).replace(/\/$/, "");
const OUT = arg("out", join(tmpdir(), "tessera-a11y"));
const QUICK = flag("quick");
const CHROME = arg("chrome", process.env.CHROME || ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find(existsSync));
const jarValue = (p) => {
  if (!p) return null;
  const line = readFileSync(p, "utf8").split("\n").find((l) => l.includes("tessera_session"));
  return line ? line.split("\t").pop().trim() : null;
};
const SESS = { admin: jarValue(arg("admin-jar")), viewer: jarValue(arg("viewer-jar")) };
if (!SESS.admin) { console.error("audit: --admin-jar with a tessera_session cookie is required"); process.exit(2); }
if (!CHROME) { console.error("audit: Chrome not found; pass --chrome"); process.exit(2); }
mkdirSync(OUT, { recursive: true });

// ── Chrome and the protocol ─────────────────────────────────────────────────
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const profile = mkdtempSync(join(tmpdir(), "tessera-a11y-chrome-"));
const port = 19300 + Math.floor(Math.random() * 600);
const chrome = spawn(CHROME, ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`,
  "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--hide-scrollbars", "about:blank"], { stdio: "ignore" });
// Interrupted, the browser and its profile go too.
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    chrome.kill();
    setTimeout(() => { try { rmSync(profile, { recursive: true, force: true }); } catch { /* best effort */ } process.exit(130); }, 300);
  });
}
let targets;
for (let i = 0; i < 60; i++) {
  try { targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json(); if (targets.length) break; } catch { /* not up yet */ }
  await sleep(250);
}
const ws = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r));
let seq = 0;
const pending = new Map();
const listeners = new Map();
let inflight = new Set(), lastNet = Date.now();
ws.addEventListener("message", (m) => {
  const d = JSON.parse(m.data);
  if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); return; }
  if (d.method === "Network.requestWillBeSent") { inflight.add(d.params.requestId); lastNet = Date.now(); }
  // A response counts as done once it arrives: a page may leave a body it
  // does not need unread, and then Chrome never reports loadingFinished.
  if (d.method === "Network.responseReceived" || d.method === "Network.loadingFinished" || d.method === "Network.loadingFailed") { inflight.delete(d.params.requestId); lastNet = Date.now(); }
  const fn = listeners.get(d.method);
  if (fn) fn(d.params);
});
const send = (method, params = {}) => new Promise((r) => { const i = ++seq; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
async function ev(expr) {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.result && r.result.exceptionDetails) throw new Error(r.result.exceptionDetails.exception?.description || "evaluate failed");
  return r.result?.result?.value;
}
async function idle(min = 120, max = 6000) {
  const t0 = Date.now();
  await sleep(min);
  while (Date.now() - t0 < max) {
    if (inflight.size === 0 && Date.now() - lastNet > 200) break;
    await sleep(60);
  }
  await ev("new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))");
}
async function key(k, mods = 0, text) {
  const codes = { Tab: 9, Enter: 13, Escape: 27, " ": 32, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40, Home: 36, End: 35, PageUp: 33, PageDown: 34, k: 75 };
  const base = { key: k, code: k === " " ? "Space" : k.length === 1 ? "Key" + k.toUpperCase() : k, windowsVirtualKeyCode: codes[k] || 0, modifiers: mods };
  await send("Input.dispatchKeyEvent", { type: text || k === "Enter" || k === " " ? "keyDown" : "rawKeyDown", ...base, ...(text ? { text } : k === "Enter" ? { text: "\r" } : k === " " ? { text: " " } : {}) });
  await send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
}
const SHIFT = 8, CTRL = 2;

await send("Page.enable"); await send("Network.enable"); await send("Runtime.enable");

async function setView(cfg) {
  await send("Emulation.setDeviceMetricsOverride", { width: cfg.w, height: cfg.h || 900, deviceScaleFactor: 1, mobile: cfg.w < 500 });
  await send("Emulation.setTouchEmulationEnabled", { enabled: cfg.w < 500, maxTouchPoints: cfg.w < 500 ? 5 : 1 });
  await send("Emulation.setEmulatedMedia", { features: [
    { name: "prefers-color-scheme", value: cfg.os || "light" },
    { name: "prefers-reduced-motion", value: cfg.rm ? "reduce" : "no-preference" }] });
}
async function setCookie(role) {
  await send("Network.clearBrowserCookies");
  if (role && SESS[role]) await send("Network.setCookie", { name: "tessera_session", value: SESS[role], url: BASE });
}
// load is a real page load. Navigating from one hash to another on the same
// page would not reload it, so it goes through a blank page first.
async function load(hash = "") {
  await send("Page.navigate", { url: "about:blank" });
  await send("Page.navigate", { url: BASE + "/" + hash });
  await idle(400, 10000);
  await ev(CHECKS + ";true");
}
async function prefs(cfg) {
  await ev(`TesseraAppearance.apply(${JSON.stringify({ appearance: cfg.theme || "system", text_size: cfg.text || "default", density: cfg.density || "comfortable" })}); true`);
}
async function go(hash) {
  await ev(`history.replaceState(null, "", ${JSON.stringify(hash)}); showView(route().name, route().params); true`);
  await idle();
}

// ── findings ────────────────────────────────────────────────────────────────
const findings = new Map();
let visits = 0, keyChecks = 0, tileChecks = 0;
function record(f, where) {
  const k = [f.rule, where.screen, f.at, f.detail.replace(/[\d.]+:1/g, "n:1").replace(/\d+x\d+px/g, "WxHpx")].join("|");
  if (!findings.has(k)) findings.set(k, { rule: f.rule, screen: where.screen, at: f.at, detail: f.detail, seen: [] });
  const e = findings.get(k);
  if (e.seen.length < 12) e.seen.push(where.cfg);
}
const fail = (rule, screen, at, detail, cfg = "") => record({ rule, at, detail }, { screen, cfg });

// ── what to visit ───────────────────────────────────────────────────────────
const SECTIONS_ADMIN = ["appearance", "account", "scanning", "sources", "notifications", "users", "tokens", "backup", "server", "icons", "about"];
const SECTIONS_VIEWER = ["appearance", "account", "about"];
const SCREENS = [
  { name: "mosaic", hash: "#network" },
  { name: "list", hash: "#network?view=list" },
  { name: "selection", hash: "#network", act: `(() => { const i = net.map.entries.findIndex((e) => e.stable_id); selectAddress(net.map.entries[i].ip); })()` },
  { name: "ledger-dialog", hash: "#network", act: `openHost(hostsData.find((h) => (h.ips || []).length).stable_id)` },
  { name: "palette", hash: "#network", act: `openPalette()` },
  { name: "changes", hash: "#changes" },
  { name: "changes-30d", hash: "#changes?range=30d" },
  { name: "exclusions", hash: "#exclusions" },
  { name: "exclusion-form", hash: "#exclusions", roles: ["admin"], act: `document.getElementById("ko-add-btn").click()` },
  { name: "accepted", hash: "#accepted" },
  { name: "sources", hash: "#sources" },
  { name: "coverage", hash: "#coverage" },
  { name: "corrections", hash: "#corrections" },
  { name: "devices", hash: "#devices" },
  { name: "topology", hash: "#topology" },
  { name: "ports", hash: "#ports" },
  { name: "security", hash: "#security" },
  { name: "observations", hash: "#observations" },
  { name: "activity", hash: "#activity" },
  { name: "system", hash: "#system", roles: ["admin"] },
  { name: "welcome", hash: "#welcome", roles: ["admin"] },
  { name: "component-sheet", hash: "#design" },
  { name: "user-form", hash: "#settings?section=users", roles: ["admin"], act: `document.getElementById("user-add-btn").click()` },
  { name: "token-form", hash: "#settings?section=tokens", roles: ["admin"], act: `document.getElementById("token-add-btn").click()` },
  // Two-step sign-in in Your account (2.1.0): ada has it on (required), vera
  // has it off. Vera's setup is started with her synthetic password and never
  // confirmed, so nothing changes on the sandbox.
  { name: "two-step-recovery-form", hash: "#settings?section=account", roles: ["admin"], expect: "ts-rc-code", act: `document.querySelector('[data-ts-open="ts-rc-form"]').click()` },
  { name: "two-step-on-form", hash: "#settings?section=account", roles: ["viewer"], expect: "ts-on-pass", act: `document.getElementById("ts-on").click()` },
  { name: "two-step-enroll", hash: "#settings?section=account", roles: ["viewer"], expect: "ts-en-code",
    act: `(async () => { document.getElementById("ts-on").click(); document.getElementById("ts-on-pass").value = "synthetic-pass-456"; document.getElementById("ts-on-form").requestSubmit(); for (let i = 0; i < 40 && !document.getElementById("ts-en-code"); i++) await new Promise((r) => setTimeout(r, 50)); })()` },
];
for (const s of SECTIONS_ADMIN) SCREENS.push({ name: "settings-" + s, hash: "#settings?section=" + s, roles: SECTIONS_VIEWER.includes(s) ? ["admin", "viewer"] : ["admin"] });

// Synthetic two-step answers for the signed-out cards: an invented key and
// recovery codes, and a placeholder drawing where the QR code goes.
const SYNTH_ENROLL = {
  secret: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
  uri: "otpauth://totp/Tessera:ada@sandbox?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567&issuer=Tessera",
  qr_svg: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29" role="img" aria-label="QR code for your authenticator app"><rect width="29" height="29" fill="#fff"/><path fill="#000" d="M4 4h7v7h-7zM18 4h7v7h-7zM4 18h7v7h-7zM14 14h2v2h-2z"/></svg>',
};
const SYNTH_CODES = ["0123-4567-89ab-cdef", "ghjk-mnpq-rstv-wxyz", "abcd-efgh-jkmn-pqrs", "tvwx-yz01-2345-6789", "aaaa-bbbb-cccc-dddd",
  "eeee-ffff-gggg-hhhh", "jjjj-kkkk-mmmm-nnnn", "pppp-qqqq-rrrr-ssss", "tttt-vvvv-wwww-xxxx", "yyyy-zzzz-0000-1111"];

const CONFIGS = QUICK ? [
  { id: "1440-light", w: 1440, os: "light", tab: true },
  { id: "320-dark", w: 320, os: "dark", targets: 44 },
] : [
  { id: "1440-light", w: 1440, os: "light", tab: true },
  { id: "1440-dark", w: 1440, os: "dark", tab: true },
  { id: "1440-dark-chosen", w: 1440, os: "light", theme: "dark" },
  { id: "390-light", w: 390, os: "light", targets: 44, tab: true },
  { id: "390-dark", w: 390, os: "dark", targets: 44 },
  { id: "320-light", w: 320, os: "light", targets: 44 },
  { id: "320-dark-large", w: 320, os: "dark", text: "large", targets: 44, tab: true },
  { id: "720-zoom200-light", w: 720, os: "light", tab: true },
  { id: "1440-large-compact", w: 1440, os: "light", text: "large", density: "compact" },
  { id: "390-large-compact-dark", w: 390, os: "dark", text: "large", density: "compact", targets: 44 },
  { id: "1440-reduced-motion", w: 1440, os: "light", rm: true },
];

// ── the tab walk ────────────────────────────────────────────────────────────
// Presses Tab through the screen from the top, measuring the focus ring on
// every stop, and reports a trap if focus stops moving.
async function tabWalk(screen, cfg, max = 160) {
  await ev(`document.activeElement && document.activeElement.blur(); window.scrollTo(0, 0); true`);
  let first = null, prev = null, same = 0, stops = 0;
  for (let i = 0; i < max; i++) {
    await key("Tab");
    const r = await ev(`(() => { const f = TesseraAudit.focusRing(); const el = document.activeElement; const b = el && el.getBoundingClientRect ? el.getBoundingClientRect() : { top: 0, left: 0 }; f.key = TesseraAudit.describe(el) + "@" + Math.round(b.left + scrollX) + "," + Math.round(b.top + scrollY) + ":" + (el ? (el.textContent || el.value || "").trim().slice(0, 20) : ""); return f; })()`);
    if (r.at === "body") break;
    if (first === null) first = r.key;
    else if (r.key === first) break;
    if (r.key === prev) { if (++same >= 2) { fail("keyboard", screen, r.at, "focus stops moving on Tab (keyboard trap)", cfg); break; } } else same = 0;
    prev = r.key;
    stops++;
    if (!r.ok) fail("focus-visible", screen, r.at, r.why, cfg);
    if (r.obscured) fail("focus-obscured", screen, r.at, "focused element is covered by another element", cfg);
  }
  return stops;
}

// ── keyboard scenarios (admin, desktop, light) ─────────────────────────────
async function keyboardScenarios() {
  const S = "keyboard";
  const check = (ok, at, detail) => { keyChecks++; if (!ok) fail("keyboard", S, at, detail, "1440-light"); };
  const active = () => ev(`(() => { const el = document.activeElement; return { at: TesseraAudit.describe(el), id: el.id, label: el.getAttribute("aria-label") || "", inDetail: !!el.closest("#detail"), inPalette: !!el.closest("#palette"), inMain: !!el.closest("main") || el.tagName === "MAIN", href: el.getAttribute("href") || "", text: el.textContent.trim().slice(0, 40) }; })()`);

  // Skip link: the first Tab stop, and it lands in main without leaving the
  // screen it was used on.
  await load("#changes"); await idle();
  await ev(`document.activeElement.blur(); true`);
  await key("Tab");
  let a = await active();
  check(/^#/.test(a.href) && /skip/i.test(a.text), a.at, `first Tab stop is "${a.text}", not a skip link`);
  await key("Enter"); await idle();
  a = await active();
  check(a.inMain, a.at, "the skip link does not move focus into main");
  const stayed = await ev(`location.hash.startsWith("#changes") && !document.getElementById("view-changes").classList.contains("hidden")`);
  check(stayed, ".skip-link", "the skip link leaves the screen it was used on");

  // Mosaic: one tab stop, arrows move, tiles say their state, Enter selects,
  // Enter again opens the device, the dialog traps focus, Escape returns it.
  await go("#network");
  await ev(`document.querySelector('.bed .tile[tabindex="0"]').focus(); true`);
  a = await active();
  const start = a.id;
  check(/^tile-\d+$/.test(start), a.at, "the mosaic's tab stop is not a tile");
  check(/in use|free|not seen lately|reserved/.test(a.label), a.at, `tile label "${a.label}" does not state the tile's state`);
  const stops = await ev(`document.querySelectorAll('.bed [tabindex="0"]').length`);
  check(stops === 1, ".bed", `${stops} tab stops in the mosaic; expected one (roving tabindex)`);
  await key("ArrowRight"); a = await active();
  check(a.id === "tile-" + (Number(start.slice(5)) + 1), a.at, "ArrowRight does not move to the next tile");
  await key("ArrowDown"); a = await active();
  check(a.id === "tile-" + (Number(start.slice(5)) + 17), a.at, "ArrowDown does not move one row down");
  await key("Home", CTRL); a = await active();
  check(a.id === "tile-0", a.at, "Ctrl+Home does not go to the first tile");
  const dev = await ev(`net.map.entries.findIndex((e) => e.stable_id)`);
  await ev(`focusTile(${dev}); true`);
  await key("Enter"); await idle();
  const sel = await ev(`({ pressed: document.getElementById("tile-${dev}").getAttribute("aria-selected"), panel: !document.getElementById("selection").classList.contains("hidden") })`);
  check(sel.pressed === "true" && sel.panel, `#tile-${dev}`, "Enter does not select the tile and show it");
  await key("Enter"); await idle();
  a = await active();
  check(a.inDetail, a.at, "Enter on the selected tile does not open the device dialog with focus in it");
  let escaped = false;
  for (let i = 0; i < 40; i++) { await key("Tab"); a = await active(); if (!a.inDetail) { escaped = true; break; } }
  check(!escaped, a.at, "Tab leaves the open device dialog");
  for (let i = 0; i < 5; i++) { await key("Tab", SHIFT); a = await active(); if (!a.inDetail) { escaped = true; break; } }
  check(!escaped, a.at, "Shift+Tab leaves the open device dialog");
  await key("Escape"); await idle();
  a = await active();
  const open = await ev(`!document.getElementById("detail").classList.contains("hidden")`);
  check(!open, "#detail", "Escape does not close the device dialog");
  check(a.id === "tile-" + dev, a.at, "closing the device dialog does not return focus to the tile");

  // Palette: Ctrl+K opens with focus in the field, Tab stays inside, Escape
  // closes and returns focus.
  await ev(`focusTile(${dev}); true`);
  await key("k", CTRL); await idle();
  a = await active();
  check(a.id === "palette-input", a.at, "Ctrl+K does not focus the search field");
  for (let i = 0; i < 4; i++) await key("Tab");
  a = await active();
  check(a.inPalette, a.at, "Tab leaves the open search");
  await key("Escape"); await idle();
  a = await active();
  check(a.id === "tile-" + dev, a.at, "closing the search does not return focus");

  // Export menu: opens from the keyboard and Escape closes it.
  await ev(`document.querySelector("#export summary").focus(); true`);
  await key("Enter");
  const exOpen = await ev(`document.getElementById("export").open`);
  check(exOpen, "#export", "Enter does not open the export menu");
  await key("Escape");
  const exClosed = await ev(`!document.getElementById("export").open && document.activeElement === document.querySelector("#export summary")`);
  check(exClosed, "#export", "Escape does not close the export menu and return focus to it");

  // Exclusion form: opens from the keyboard with focus in the first field;
  // Escape closes it and returns focus to the button.
  await go("#exclusions");
  await ev(`document.getElementById("ko-add-btn").focus(); true`);
  await key("Enter"); await idle();
  a = await active();
  check(a.id === "ko-target", a.at, "Add an exclusion does not move focus into the form");
  await key("Escape"); await idle();
  a = await active();
  check(a.id === "ko-add-btn", a.at, "Escape does not close the exclusion form and return focus");

  // Settings: a section link moves focus to the section's heading.
  await go("#settings?section=appearance");
  await ev(`document.querySelector('#set-nav a[data-section="about"]').focus(); true`);
  await key("Enter"); await idle();
  a = await active();
  check(a.id === "set-h", a.at, "a Settings section link does not move focus to the section heading");

  // Live regions: a polite status region exists outside the redrawn views.
  const live = await ev(`[...document.querySelectorAll('[aria-live], [role=status], [role=alert]')].map((e) => e.id).filter(Boolean)`);
  check(live.includes("page-live") && live.includes("ledger-live"), "body", "page or ledger live region missing");

  // Tiles say in words what their marks show: every tile carries its state,
  // a cut tile says it is kept out of probing, a chipped one that sources
  // disagree, and a glazed one its family.
  for (const net of await ev(`net.subnets.filter((s) => !s.cidr.includes(":")).map((s) => s.cidr)`)) {
    await go("#network?net=" + encodeURIComponent(net));
    const bad = await ev(`(() => {
      const out = [];
      const fam = Object.values(TesseraMosaic.FAMILY_LABEL).map((f) => f.toLowerCase());
      for (const t of document.querySelectorAll(".bed .tile")) {
        const l = (t.getAttribute("aria-label") || "").toLowerCase();
        if (!/in use|free|not seen lately|reserved|network address|broadcast address|hidden device/.test(l)) out.push(t.id + " has no state: " + l);
        if (t.classList.contains("excluded") && !l.includes("kept out of probing")) out.push(t.id + " is cut but its label does not say kept out: " + l);
        if (t.classList.contains("conflict") && !l.includes("sources disagree")) out.push(t.id + " is chipped but its label does not say sources disagree: " + l);
        if (t.classList.contains("new") && !/\\bnew\\b/.test(l)) out.push(t.id + " has the new rim but its label does not say new: " + l);
        if (/\\bf-(?!decoy)/.test(t.className) && !fam.some((f) => l.includes(f))) out.push(t.id + " is glazed but its label names no family: " + l);
        // The tooltip names the family too, named device or not.
        const e = net.map.entries[Number(t.dataset.i)];
        if (e && e.family && TesseraMosaic.inUse(e) && !tipText(e).split("\\n").includes(TesseraMosaic.FAMILY_LABEL[e.family])) out.push(t.id + " tooltip has no family line: " + tipText(e).replace(/\\n/g, " | "));
      }
      return { n: document.querySelectorAll(".bed .tile").length, out };
    })()`);
    check(bad.n > 0, net, "the mosaic drew no tiles");
    for (const b of bad.out.slice(0, 5)) check(false, net, b);
    keyChecks += bad.n;
  }
}

// ── tiles, measured in pixels ───────────────────────────────────────────────
function decodePNG(buf) {
  let p = 8, w = 0, h = 0, ct = 0;
  const idat = [];
  while (p < buf.length) {
    const len = buf.readUInt32BE(p), type = buf.toString("ascii", p + 4, p + 8);
    const data = buf.subarray(p + 8, p + 8 + len);
    if (type === "IHDR") { w = data.readUInt32BE(0); h = data.readUInt32BE(4); ct = data[9]; }
    else if (type === "IDAT") idat.push(data);
    p += 12 + len;
  }
  const bpp = ct === 6 ? 4 : 3;
  const raw = inflateSync(Buffer.concat(idat));
  const px = Buffer.alloc(w * h * bpp), stride = w * bpp;
  for (let y = 0; y < h; y++) {
    const f = raw[y * (stride + 1)], src = y * (stride + 1) + 1;
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? px[y * stride + x - bpp] : 0, b = y ? px[(y - 1) * stride + x] : 0, c = x >= bpp && y ? px[(y - 1) * stride + x - bpp] : 0;
      let v = raw[src + x];
      if (f === 1) v += a; else if (f === 2) v += b; else if (f === 3) v += (a + b) >> 1;
      else if (f === 4) { const pp = a + b - c, pa = Math.abs(pp - a), pb = Math.abs(pp - b), pc = Math.abs(pp - c); v += pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
      px[y * stride + x] = v & 255;
    }
  }
  return { w, h, at: (x, y) => { const i = (Math.min(h - 1, Math.max(0, y)) * w + Math.min(w - 1, Math.max(0, x))) * bpp; return [px[i], px[i + 1], px[i + 2]]; } };
}

const FAMILY_NAMES = ["infra", "compute", "personal", "media", "things", "periph", "unknown"];
async function measureTiles(theme) {
  const S = "tiles";
  const cfgId = "1440-" + theme;
  // The legend shows every family and state on the floor; the bed shows the
  // marks as they occur. A probe row adds every family not seen lately, and
  // stone with the cut, which the synthetic floor may not have; it is drawn
  // with the floor's own classes and removed afterward.
  const rects = await ev(`(() => {
    const out = [];
    const take = (el, where) => { const r = el.getBoundingClientRect(); out.push({ cls: el.className, where, x: r.left + scrollX, y: r.top + scrollY, w: r.width, h: r.height }); };
    for (const el of document.querySelectorAll("#floor-legend .tile")) take(el, "legend");
    const seen = new Set();
    for (const el of document.querySelectorAll(".bed .tile")) { if (!seen.has(el.className)) { seen.add(el.className); take(el, "bed"); } }
    const probe = document.createElement("div");
    probe.id = "a11y-tile-probe"; probe.className = "mosaic"; probe.style.cssText = "--cols:9;margin:8px";
    probe.innerHTML = ${JSON.stringify(FAMILY_NAMES)}.map((f) => '<span class="tile f-' + f + ' stale"></span>').join("") +
      '<span class="tile f-unknown excluded"></span><span class="tile f-unknown stale excluded"></span>' +
      ${JSON.stringify(FAMILY_NAMES)}.map((f) => '<span class="tile f-' + f + ' reserved"></span>').join("") +
      '<span class="tile f-unknown reserved excluded"></span>';
    (document.querySelector("#floor-legend") || document.querySelector("main")).after(probe);
    for (const el of probe.children) take(el, "probe");
    return out;
  })()`);
  const glaze = {}, faded = {}, dot = {};
  for (const t of rects) {
    tileChecks++;
    const pad = 3, scale = 4;
    const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: t.x - pad, y: t.y - pad, width: t.w + 2 * pad, height: t.h + 2 * pad, scale } });
    const img = decodePNG(Buffer.from(shot.result.data, "base64"));
    const P = (cx, cy) => img.at(Math.floor((cx + pad) * scale), Math.floor((cy + pad) * scale));
    const mortar = P(-1.5, t.h / 2);
    const cls = t.cls;
    const fam = (/f-(\w+)/.exec(cls) || [])[1];
    // The edge: the most contrasting pixel in the outer 2 px ring.
    let edge = 0;
    for (let s = 0; s <= t.w; s += 0.5) for (const d of [0.25, 0.75, 1.25, 1.75]) {
      for (const [x, y] of [[s, d], [s, t.h - d], [d, s], [t.w - d, s]]) edge = Math.max(edge, A.ratio(P(x, y), mortar));
    }
    const free = /\bfree\b/.test(cls);
    // The glaze, sampled clear of the marks: upper left, except on cut stone,
    // whose dot sits there, where the lower right is clear instead.
    const g = fam === "unknown" && /\bexcluded\b/.test(cls) ? P(t.w * 0.8, t.h * 0.8) : P(t.w * 0.2, t.h * 0.2);
    if (fam && !/stale|reserved|decoy|excluded|conflict|new/.test(cls) && !free && !glaze[fam]) glaze[fam] = g;
    if (fam && t.where === "probe" && /^tile f-\w+ stale$/.test(cls)) faded[fam] = g;
    if (!free && edge + 0.005 < 3) fail("contrast-tile", S, `${t.where} .${cls.replace(/\s+/g, ".")}`, `tile edge ${edge.toFixed(2)}:1 against the mortar; needs 3:1`, cfgId);
    // Marks: a mark reads when it holds a 3:1 boundary of its own, against
    // the glaze or between its parts (the cut's dark edges against its light
    // band), so this takes the lightest and darkest pixel in the mark's
    // region, with the glaze (or, on a bare tile, the mortar) included.
    const ref = free ? mortar : g;
    const mark = (x0, y0, x1, y1) => {
      let lo = A.luminance(ref), hi = lo;
      for (let x = x0; x <= x1; x += 0.25) for (let y = y0; y <= y1; y += 0.25) { const l = A.luminance(P(x, y)); if (l < lo) lo = l; if (l > hi) hi = l; }
      return (hi + 0.05) / (lo + 0.05);
    };
    const marks = [];
    if (/\bconflict\b/.test(cls)) marks.push(["sources-disagree chip", mark(t.w * 0.55, 0.5, t.w - 0.5, t.h * 0.45)]);
    if (/\bexcluded\b/.test(cls)) marks.push(["kept-out cut", mark(t.w * 0.3, t.h * 0.3, t.w * 0.7, t.h * 0.7)]);
    if (/\bnew\b/.test(cls)) marks.push(["new rim", mark(1, 1, t.w - 1, 4.5)]);
    if (/\bdecoy\b/.test(cls)) marks.push(["decoy ring", mark(t.w * 0.25, t.h * 0.25, t.w * 0.75, t.h * 0.75)]);
    if (free && !/netedge|excluded/.test(cls)) marks.push(["free pin-prick", mark(t.w * 0.4, t.h * 0.4, t.w * 0.6, t.h * 0.6)]);
    // Stone carries a dot: centered, or in the upper-left glaze when the cut
    // runs through the center. Measured on the dot alone against the glaze,
    // or against the mortar on a reserved tile, which has no glaze.
    if (fam === "unknown" && !/decoy/.test(cls)) {
      const c = /\bexcluded\b/.test(cls) ? 0.27 : 0.5;
      let lo = A.luminance(/\breserved\b/.test(cls) ? mortar : g), hi = lo;
      for (let x = c - 0.05; x <= c + 0.05; x += 0.02) for (let y = c - 0.05; y <= c + 0.05; y += 0.02) { const l = A.luminance(P(t.w * x, t.h * y)); if (l < lo) lo = l; if (l > hi) hi = l; }
      const r = (hi + 0.05) / (lo + 0.05);
      marks.push(["stone dot", r]);
      const state = /\breserved\b/.test(cls) ? "reserved" : /\bstale\b/.test(cls) ? "faded" : "active";
      dot[state] = (dot[state] ?? true) && r + 0.005 >= 3;
    }
    for (const [what, r] of marks) if (r + 0.005 < 3) fail("contrast-tile", S, `${t.where} .${cls.replace(/\s+/g, ".")}`, `${what} ${r.toFixed(2)}:1; needs 3:1`, cfgId);
  }
  await ev(`document.getElementById("a11y-tile-probe")?.remove(), true`);
  return { glaze, faded, dot };
}

// Color vision: every pair of family glazes, measured on the rendered tiles,
// must differ by ΔE ≥ 10 under normal vision and protanopia, deuteranopia and
// tritanopia simulation, in both themes, so a family never rests on hue alone.
// Glazes in full must also differ by a lightness ratio of at least 1.4:1, and
// faded glazes ("not seen lately") by ΔE ≥ 10 as well.
//
// Stone carries a non-hue mark, the dot, so a pair with stone may fall short
// of a bar wherever the dot was measured at 3:1 on that state of the tile;
// it fails if the dot is missing.
//
// The other glazes sit in lightness bands (docs/design-2.0.md §4). Two pairs
// share a band and cannot meet the lightness bar; they are listed here and
// reported as open. A listed pair still fails below ΔE 10, and the entry
// fails as stale once the pair passes on lightness, so the list cannot hide a
// regression.
const CVD_MIN_DELTA_E = 10, CVD_MIN_LIGHTNESS = 1.4;
const AWAITING_CUE = new Set(["infra/media", "compute/personal"]);
function colorVision({ glaze, faded, dot }, theme, report) {
  const S = "color-vision";
  for (const [what, set] of [["family glazes", glaze], ["faded family glazes", faded]]) {
    const n = FAMILY_NAMES.filter((f) => set[f]).length;
    if (n !== FAMILY_NAMES.length) fail(S, S, theme, `only ${n} of ${FAMILY_NAMES.length} ${what} were measured`, theme);
  }
  for (const state of ["active", "faded", "reserved"]) if (!dot[state]) fail(S, S, "unknown", `${theme}: the stone dot was not measured at 3:1 on a ${state} tile`, theme);
  const short = new Map();
  for (const [state, set] of [["active", glaze], ["faded", faded]]) {
    const fams = FAMILY_NAMES.filter((f) => set[f]);
    for (const kind of ["none", "protanopia", "deuteranopia", "tritanopia"]) {
      for (let i = 0; i < fams.length; i++) for (let j = i + 1; j < fams.length; j++) {
        const a = kind === "none" ? set[fams[i]] : A.simulate(set[fams[i]], kind);
        const b = kind === "none" ? set[fams[j]] : A.simulate(set[fams[j]], kind);
        const de = A.deltaE(a, b), lr = A.ratio(a, b), pair = fams[i] + "/" + fams[j];
        const dotted = fams[j] === "unknown" && dot[state];
        report.push({ theme, state, kind, pair, deltaE: +de.toFixed(1), lightness: +lr.toFixed(2), ...(dotted && (de < CVD_MIN_DELTA_E || lr < CVD_MIN_LIGHTNESS) ? { carriedBy: "stone dot" } : {}) });
        if (de < CVD_MIN_DELTA_E && !dotted) fail(S, S, pair, `${theme} ${state} ${kind}: ΔE ${de.toFixed(1)}; needs ${CVD_MIN_DELTA_E}`, theme);
        if (state === "active" && lr < CVD_MIN_LIGHTNESS && !dotted) {
          if (!AWAITING_CUE.has(pair)) fail(S, S, pair, `${theme} ${kind}: lightness ${lr.toFixed(2)}:1; needs ${CVD_MIN_LIGHTNESS}:1`, theme);
          short.set(pair, Math.min(short.get(pair) ?? 9, lr));
        }
      }
    }
  }
  for (const pair of AWAITING_CUE) {
    if (!short.has(pair)) fail(S, S, pair, `${theme}: meets the lightness bar; remove it from AWAITING_CUE`, theme);
    else report.push({ theme, kind: "open", pair, lightness: +short.get(pair).toFixed(2), note: "shares a lightness band; differs by color only" });
  }
}

// ── first paint ─────────────────────────────────────────────────────────────
// A real page load: the colors in the first animation frame, before anything
// paints, must already be the chosen theme's.
async function firstPaint() {
  const S = "theme-load";
  const probe = await send("Page.addScriptToEvaluateOnNewDocument", { source: `requestAnimationFrame(() => { const s = getComputedStyle(document.body || document.documentElement); window.__fp = { bg: s.backgroundColor, theme: document.documentElement.getAttribute("data-theme") || "" }; });` });
  const cases = [
    { id: "system, OS dark, signed out", os: "dark", store: null, role: null, want: "dark" },
    { id: "dark chosen, OS light, signed out", os: "light", store: "dark", role: null, want: "dark" },
    { id: "light chosen, OS dark, signed out", os: "dark", store: "light", role: null, want: "light" },
    { id: "system, OS dark, signed in", os: "dark", store: null, role: "admin", want: "dark" },
    // A browser that has never seen this account: nothing saved locally, so
    // the first frame is right only if the server told the page.
    { id: "account dark, OS light, nothing saved in the browser", os: "light", store: null, role: "admin", account: "dark", want: "dark" },
  ];
  const putAppearance = (v) => ev(`fetch("/api/me/preferences", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ appearance: ${JSON.stringify(v)} }) }).then((r) => r.status)`);
  let restore = null;
  const out = [];
  for (const c of cases) {
    await setCookie(c.role);
    await setView({ w: 1440, os: c.os });
    await send("Page.navigate", { url: BASE + "/" }); await idle(300);
    if (c.account) {
      restore = await ev(`fetch("/api/me").then((r) => r.json()).then((m) => m.preferences.appearance)`);
      const code = await putAppearance(c.account);
      if (code !== 200) fail("theme-flash", S, "body", `${c.id}: could not set the account preference (HTTP ${code})`, c.id);
    }
    await ev(`(() => { try { localStorage.clear(); ${c.store ? `localStorage.setItem("tessera.appearance", "${c.store}");` : ""} } catch (e) {} return true; })()`);
    await send("Page.navigate", { url: BASE + "/" }); await idle(600, 8000);
    const r = await ev(`({ first: window.__fp, final: getComputedStyle(document.body).backgroundColor })`);
    const dark = (css) => A.luminance(parseRGB(css)) < 0.2;
    const firstDark = dark(r.first.bg), finalDark = dark(r.final);
    out.push({ case: c.id, first: r.first.bg, final: r.final });
    if ((c.want === "dark") !== firstDark || r.first.bg !== r.final) fail("theme-flash", S, "body", `${c.id}: first frame ${r.first.bg}, settled ${r.final}`, c.id);
    if (c.account && restore) { await putAppearance(restore); restore = null; }
  }
  await send("Page.removeScriptToEvaluateOnNewDocument", { identifier: probe.result.identifier });
  return out;
}
function parseRGB(css) { const m = /rgba?\(([\d.]+),?\s*([\d.]+),?\s*([\d.]+)/.exec(css); return m ? [+m[1], +m[2], +m[3]] : [0, 0, 0]; }

// ── stubbed states: sign-in, first-run setup, errors, empties ──────────────
let stub = null;
listeners.set("Fetch.requestPaused", async (p) => {
  const r = stub ? stub(p.request.url) : null;
  if (!r) { await send("Fetch.continueRequest", { requestId: p.requestId }); return; }
  await send("Fetch.fulfillRequest", { requestId: p.requestId, responseCode: r.code, responseHeaders: [{ name: "Content-Type", value: "application/json" }], body: Buffer.from(JSON.stringify(r.body)).toString("base64") });
});
async function withStub(fn, body) {
  stub = fn;
  await send("Fetch.enable", { patterns: [{ urlPattern: BASE + "/api/*" }] });
  try { await body(); } finally { stub = null; await send("Fetch.disable"); }
}
async function auditHere(screen, cfg, extra = {}) {
  visits++;
  const res = await ev(`TesseraAudit.run(${JSON.stringify({ targets: cfg.targets, reducedMotion: cfg.rm, ...extra })})`);
  for (const f of res) record(f, { screen, cfg: cfg.id });
}

// ── run ─────────────────────────────────────────────────────────────────────
const t0 = Date.now();
const report = { base: BASE, quick: QUICK, configs: CONFIGS.map((c) => c.id), tabStops: {}, cvd: [], firstPaint: [] };
try {
  for (const role of ["admin", "viewer"]) {
    if (!SESS[role]) { console.error(`audit: no ${role} jar; skipping ${role}`); continue; }
    await setCookie(role);
    for (const cfg of CONFIGS) {
      await setView(cfg);
      await load("#network");
      await prefs(cfg);
      for (const s of SCREENS) {
        if (s.roles && !s.roles.includes(role)) continue;
        await go(s.hash);
        if (s.act) { await ev(`(async () => { await (${s.act}); })()`); await idle(); }
        if (s.expect && !(await ev(`!!document.getElementById(${JSON.stringify(s.expect)})`))) fail("screen-missing", `${s.name} (${role})`, "#" + s.expect, "the screen did not show", cfg.id);
        const screen = `${s.name} (${role})`;
        await auditHere(screen, cfg);
        if (cfg.tab && !s.act) report.tabStops[`${screen} ${cfg.id}`] = await tabWalk(screen, cfg.id);
        if (s.act) await ev(`closePanels(); if (!document.getElementById("palette").classList.contains("hidden")) closePalette(); true`);
      }
    }
  }

  // Signed out: the sign-in form and first-run setup, in both themes and at
  // phone width.
  for (const cfg of CONFIGS.filter((c) => !c.rm)) {
    await setCookie(null);
    await setView(cfg);
    await load("");
    await prefs(cfg);
    await auditHere("sign-in", cfg);
    if (cfg.tab) await tabWalk("sign-in", cfg.id);
    await withStub((url) => url.endsWith("/api/me") ? { code: 401, body: { error: "unauthorized" } }
      : url.includes("/api/setup/status") ? { code: 200, body: { first_run: true, tls: false, token_required: true } } : null, async () => {
      await load(""); await prefs(cfg);
      await auditHere("first-run setup", cfg);
      if (cfg.tab) await tabWalk("first-run setup", cfg.id);
    });
    // The second step of a sign-in (2.1.0): a code, a recovery code, setting
    // up the app, and the recovery codes shown once. The enrollment answer
    // is synthetic: a made-up key and a placeholder QR drawing.
    await withStub((url) => url.endsWith("/api/me") ? { code: 401, body: { error: "unauthorized" } }
      : url.includes("/api/login/enroll") ? { code: 200, body: SYNTH_ENROLL } : null, async () => {
      await load(""); await prefs(cfg);
      const steps = [
        ["sign-in code", "cf-code", `showCode(false); document.getElementById("cf-error").textContent = TesseraSettings.stepSaid("bad_code");`],
        ["sign-in recovery code", "cf-code", `showCode(false); document.getElementById("cf-switch").click();`],
        ["sign-in recovery only", "cf-code", `showCode(true);`],
        ["two-step setup", "en-code", `await showEnroll({});`],
        ["recovery codes", "cc-list", `showCodes(${JSON.stringify(SYNTH_CODES)}, "ada");`],
        ["recovery code used", "cc-done", `showCodesLeft(3);`],
      ];
      for (const [name, want, js] of steps) {
        await ev(`(async () => { ${js} return true; })()`); await idle();
        const el = await ev(`(() => { const e = document.getElementById(${JSON.stringify(want)}); return !!e && e.getClientRects().length > 0; })()`);
        if (!el) fail("screen-missing", name, "#" + want, "the card did not show", cfg.id);
        await auditHere(name, cfg);
        if (cfg.tab) await tabWalk(name, cfg.id);
      }
    });
  }

  // Errors and empty lists, as an administrator.
  await setCookie("admin");
  for (const cfg of CONFIGS.filter((c) => ["1440-light", "390-dark", "320-dark"].includes(c.id))) {
    await setView(cfg);
    await withStub((url) => (/\/api\/(me|version|setup\/status)$/.test(url.split("?")[0]) ? null : { code: 500, body: { error: "synthetic failure for the audit" } }), async () => {
      await load("#network"); await prefs(cfg);
      for (const s of SCREENS.filter((x) => !x.act)) {
        await go(s.hash);
        await auditHere(`${s.name} (error)`, cfg);
      }
    });
    await withStub((url) => {
      const u = url.split("?")[0];
      if (u.endsWith("/api/exclusions")) return { code: 200, body: [] };
      if (u.endsWith("/api/events/summary")) return { code: 200, body: { window: { basis: "last_look", since: "2026-01-01T00:00:00Z" }, cursor: 0, total: 0, groups: [] } };
      return null;
    }, async () => {
      await load("#network"); await prefs(cfg);
      for (const h of ["#changes", "#exclusions"]) { await go(h); await auditHere(`${h.slice(1)} (empty)`, cfg); }
    });
  }

  // Keyboard paths.
  await setView(CONFIGS[0]);
  await keyboardScenarios();

  // Tiles and color vision, both themes.
  for (const theme of ["light", "dark"]) {
    await setView({ w: 1440, os: theme });
    await load("#network"); await prefs({ theme: "system" });
    const tiles = await measureTiles(theme);
    colorVision(tiles, theme, report.cvd);
  }

  report.firstPaint = await firstPaint();
} finally {
  ws.close(); chrome.kill();
  await sleep(300);
  try { rmSync(profile, { recursive: true, force: true }); } catch { /* best effort */ }
}

// ── report ──────────────────────────────────────────────────────────────────
const list = [...findings.values()].sort((a, b) => a.rule.localeCompare(b.rule) || a.screen.localeCompare(b.screen));
report.findings = list;
report.visits = visits;
report.seconds = Math.round((Date.now() - t0) / 1000);
writeFileSync(join(OUT, "a11y-report.json"), JSON.stringify(report, null, 1));
const byRule = {};
for (const f of list) byRule[f.rule] = (byRule[f.rule] || 0) + 1;
console.log(`Tessera accessibility audit: ${visits} screen audits, ${Object.values(report.tabStops).reduce((a, b) => a + b, 0)} tab stops, ${keyChecks} keyboard and tile-label checks, ${tileChecks} tiles measured, ${report.firstPaint.length} theme loads, ${report.seconds}s`);
const worst = {};
for (const c of report.cvd) {
  if (c.kind === "open") { console.log(`  color vision ${c.theme}: ${c.pair} ${c.note} (lightness ${c.lightness}:1)`); continue; }
  if (c.carriedBy) continue;
  const k = `${c.theme} ${c.state} ${c.kind}`;
  if (!worst[k] || c.deltaE < worst[k].deltaE) worst[k] = c;
}
for (const [k, c] of Object.entries(worst)) console.log(`  color vision ${k}: closest families ${c.pair}, ΔE ${c.deltaE}, lightness ${c.lightness}:1`);
if (!list.length) { console.log("No findings."); process.exit(0); }
for (const [r, n] of Object.entries(byRule)) console.log(`  ${r}: ${n}`);
for (const f of list.slice(0, Number(arg("show", 400)))) console.log(`[${f.rule}] ${f.screen} ${f.at}: ${f.detail}  (${f.seen.slice(0, 4).join(", ")}${f.seen.length > 4 ? ", …" : ""})`);
console.log(`Full report: ${join(OUT, "a11y-report.json")}`);
process.exit(1);
