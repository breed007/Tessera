// Tests for the color math in tools/a11y/checks.js, which the accessibility
// audit (tools/a11y/audit.mjs) uses to measure contrast and to simulate color
// vision. The page checks themselves need a browser and run in the audit.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const src = readFileSync(fileURLToPath(new URL("../../../tools/a11y/checks.js", import.meta.url)), "utf8");
const ctx = {};
vm.runInNewContext(src, ctx);
const A = ctx.TesseraAudit;
const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));

test("contrast ratio matches the WCAG definition at its known points", () => {
  assert.equal(A.ratio([0, 0, 0], [255, 255, 255]).toFixed(2), "21.00");
  assert.equal(A.ratio([255, 255, 255], [255, 255, 255]), 1);
  // #767676 on white is the classic 4.54:1 gray.
  assert.equal(A.ratio(hex("#767676"), [255, 255, 255]).toFixed(2), "4.54");
});

test("the light theme's ink and secondary ink meet AA on the mortar", () => {
  const mortar = hex("#d5d9d3");
  assert.ok(A.ratio(hex("#1d2a31"), mortar) >= 4.5);
  assert.ok(A.ratio(hex("#4a5a62"), mortar) >= 4.5);
});

test("a translucent color is composited before it is measured", () => {
  const edge = A.over([0, 0, 0, 0.4], [255, 255, 255]);
  assert.deepEqual(Array.from(edge, Math.round), [153, 153, 153]);
});

test("large text is 24 px, or 18.66 px at bold", () => {
  assert.equal(A.isLarge(24, 400), true);
  assert.equal(A.isLarge(19, 700), true);
  assert.equal(A.isLarge(19, 600), false);
  assert.equal(A.isLarge(15, 800), false);
});

test("color-vision simulation keeps gray as gray and folds red into green for protanopia", () => {
  for (const kind of ["protanopia", "deuteranopia", "tritanopia"]) {
    const g = A.simulate([128, 128, 128], kind);
    for (const c of g) assert.ok(Math.abs(c - 128) <= 2, `${kind} moved gray to ${g}`);
  }
  // Pure red and a green of similar lightness are far apart for typical
  // vision and close under protanopia.
  const red = [200, 40, 40], green = [90, 120, 40];
  assert.ok(A.deltaE(red, green) > 40);
  assert.ok(A.deltaE(A.simulate(red, "protanopia"), A.simulate(green, "protanopia")) < A.deltaE(red, green) / 2);
});

test("deltaE is zero for one color and grows with difference", () => {
  assert.equal(A.deltaE([10, 20, 30], [10, 20, 30]), 0);
  assert.ok(A.deltaE([0, 0, 0], [255, 255, 255]) > 99);
});
