// Tests for internal/web/assets/focus.js, run by CI with `node --test
// internal/web/jstest`. The module has no DOM lookups of its own; the
// elements here are stand-ins with the few properties it reads.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const asset = (name) => readFileSync(fileURLToPath(new URL(`../assets/${name}`, import.meta.url)), "utf8");
const ctx = {};
vm.runInNewContext(asset("focus.js"), ctx);
const F = ctx.TesseraFocus;

let focused = null;
const el = (id, { shown = true, connected = true } = {}) => {
  const e = { id, isConnected: connected, offsetParent: shown ? {} : null, focus() { focused = e; } };
  return e;
};
const none = () => null;

test("closing returns focus to what opened the overlay", () => {
  focused = null;
  const tile = el("tile-12");
  const body = el("");
  assert.equal(F.remember(body, body), null);
  assert.equal(F.restore(F.remember(tile, body), none, el("detail-close")), tile);
  assert.equal(focused, tile);
});

test("a redrawn opener is found again by id", () => {
  focused = null;
  const fresh = el("tile-12");
  const saved = F.remember(el("tile-12"), null);
  saved.el.isConnected = false;
  assert.equal(F.restore(saved, (id) => (id === "tile-12" ? fresh : null), null), fresh);
});

// The palette opened over the device dialog: its input had focus, and the
// palette is now hidden, so the keyboard goes to the dialog's close button
// rather than the page body.
test("with the opener gone, focus falls back to the dialog underneath", () => {
  focused = null;
  const close = el("detail-close");
  const input = el("palette-input", { shown: false });
  assert.equal(F.restore(F.remember(input, null), none, close), close);
  assert.equal(F.restore(null, none, close), close);
  assert.equal(focused, close);
  assert.equal(F.restore(null, none, null), null);
});

test("closing the palette restores focus, with the dialog as fallback", () => {
  const app = asset("app.js");
  assert.match(app, /function closePalette\(\) \{[\s\S]{0,200}FOCUS\.restore\(o, [^\n]*panelOpen\(\) \? \$\("detail-close"\)/);
  assert.match(asset("index.html"), /<script src="focus\.js"><\/script>\s*<script src="app\.js">/);
});
