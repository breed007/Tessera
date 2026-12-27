// Tests for internal/web/assets/appearance.js, run by CI with `node --test
// internal/web/jstest`. The script is loaded into a minimal fake browser: just
// enough DOM and storage for it to run, no dependencies.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const SRC = readFileSync(fileURLToPath(new URL("../assets/appearance.js", import.meta.url)), "utf8");

function storage(init) {
  const m = new Map(Object.entries(init || {}));
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, String(v)),
    removeItem: (k) => m.delete(k),
    dump: () => Object.fromEntries(m),
  };
}

function element() {
  const attrs = {}, kids = [], handlers = {};
  return {
    attrs, kids, handlers, type: "", textContent: "", innerHTML: "",
    classList: { add() {} },
    setAttribute: (k, v) => { attrs[k] = String(v); },
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
    removeAttribute: (k) => { delete attrs[k]; },
    addEventListener: (ev, fn) => { handlers[ev] = fn; },
    appendChild: (c) => kids.push(c),
  };
}

// load runs appearance.js in a fresh page. local and session seed storage;
// both persist across loads when the same objects are passed in.
function load(local, session, cookie = "") {
  const root = element();
  const window = {
    localStorage: local, sessionStorage: session,
    document: { documentElement: root, cookie, querySelectorAll: () => [], createElement: element },
  };
  window.window = window;
  vm.runInNewContext(SRC, window);
  return { A: window.TesseraAppearance, root };
}

function click(el, choice) {
  el.kids.find((b) => b.attrs["data-appearance-choice"] === choice).handlers.click();
}

test("first paint applies the stored choice and ignores junk", () => {
  let { root } = load(storage({ "tessera.appearance": "dark", "tessera.density": "compact" }), storage());
  assert.equal(root.attrs["data-theme"], "dark");
  assert.equal(root.attrs["data-density"], "compact");
  ({ root } = load(storage({ "tessera.appearance": "sepia" }), storage()));
  assert.equal(root.attrs["data-theme"], undefined, "an unknown value falls back to System");
});

test("the account's choice from the server cookie paints first, over this browser's copy", () => {
  // A browser that has never seen the account: nothing stored locally.
  let { root } = load(storage(), storage(), "tessera_session=x; tessera_prefs=dark.large.compact");
  assert.equal(root.attrs["data-theme"], "dark");
  assert.equal(root.attrs["data-text-size"], "large");
  assert.equal(root.attrs["data-density"], "compact");
  ({ root } = load(storage({ "tessera.appearance": "dark" }), storage(), "tessera_prefs=light.default.comfortable"));
  assert.equal(root.attrs["data-theme"], "light", "the account wins, as in reconcile");
  ({ root } = load(storage({ "tessera.appearance": "dark" }), storage(), "tessera_prefs=sepia.huge.cozy"));
  assert.equal(root.attrs["data-theme"], "dark", "junk in the cookie is ignored");
});

test("unavailable storage falls back to the defaults", () => {
  const broken = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); }, removeItem() { throw new Error("denied"); } };
  const { A, root } = load(broken, broken);
  assert.equal(root.attrs["data-theme"], undefined);
  assert.deepEqual(A.reconcile({}), null);
});

test("the account's saved choice wins", () => {
  const local = storage({ "tessera.appearance": "light" });
  const { A, root } = load(local, storage());
  assert.equal(A.reconcile({ appearance: "dark", text_size: "large", density: "comfortable", updated_at: "2026-12-09T00:00:00Z" }), null);
  assert.equal(root.attrs["data-theme"], "dark");
  assert.equal(local.dump()["tessera.appearance"], "dark", "written back for the next first paint");
});

test("a choice made on the sign-in page is carried onto an account with none", () => {
  const local = storage(), session = storage();
  const { A } = load(local, session);
  const sw = element();
  A.renderSwitch(sw); // signed out: no save callback
  click(sw, "dark");
  const carry = load(local, session).A.reconcile({ appearance: "system", text_size: "default", density: "comfortable" });
  assert.equal(carry && carry.appearance, "dark");
});

test("the previous user's choice is not written to the next user's account", () => {
  const local = storage(), session = storage();
  // User A, signed in, picks dark (saved through the callback, not marked).
  let { A } = load(local, session);
  const sw = element();
  A.renderSwitch(sw, () => {});
  click(sw, "dark");
  A.forgetChoice(); // sign-out
  // User B signs in with nothing saved.
  const next = load(local, session);
  assert.equal(next.A.reconcile({ appearance: "system", text_size: "default", density: "comfortable" }), null);
  assert.equal(next.root.attrs["data-theme"], undefined, "B sees the defaults, not A's dark");
  assert.equal(local.dump()["tessera.appearance"], "system");
});

test("sign-out returns the sign-in page to the defaults", () => {
  const local = storage({ "tessera.appearance": "dark", "tessera.textSize": "large", "tessera.density": "compact" });
  const { A, root } = load(local, storage());
  assert.equal(root.attrs["data-theme"], "dark");
  A.signOut();
  assert.equal(root.attrs["data-theme"], undefined, "System, not the last user's dark");
  assert.equal(root.attrs["data-text-size"], undefined);
  assert.equal(root.attrs["data-density"], undefined);
  assert.deepEqual(local.dump(), {}, "nothing of the last user's choice left in this browser");
  const next = load(local, storage());
  assert.equal(next.root.attrs["data-theme"], undefined, "the reloaded sign-in page is in the defaults");
});

test("a sign-in page choice is carried once, then forgotten", () => {
  const local = storage(), session = storage();
  const { A } = load(local, session);
  const sw = element();
  A.renderSwitch(sw);
  click(sw, "light");
  assert.ok(load(local, session).A.reconcile({}));
  assert.equal(load(local, session).A.reconcile({}), null);
});

test("a session the server ended returns the sign-in page to the defaults", () => {
  const local = storage(), session = storage();
  // Signed in with dark saved on the account.
  let { A } = load(local, session);
  A.reconcile({ appearance: "dark", text_size: "large", density: "compact", updated_at: "2026-12-01T00:00:00Z" });
  // The session expires; the next page load gets a 401 and shows sign-in.
  const next = load(local, session);
  assert.equal(next.root.attrs["data-theme"], "dark", "first paint still has the browser's copy");
  next.A.sessionEnded();
  assert.equal(next.root.attrs["data-theme"], undefined, "System, not the expired account's dark");
  assert.equal(next.root.attrs["data-text-size"], undefined);
  assert.deepEqual(local.dump(), {}, "nothing of the expired account's choice left in this browser");
});

test("a choice made on the sign-in page survives the sign-in page showing again", () => {
  const local = storage(), session = storage();
  let { A } = load(local, session);
  A.reconcile({ appearance: "dark", text_size: "default", density: "comfortable", updated_at: "2026-12-01T00:00:00Z" });
  A.signOut();
  const signedOut = load(local, session);
  const sw = element();
  signedOut.A.renderSwitch(sw);
  click(sw, "light");
  const again = load(local, storage()); // a new browser session, still signed out
  again.A.sessionEnded();
  assert.equal(again.root.attrs["data-theme"], "light", "the sign-in page choice is the browser's own");
});
