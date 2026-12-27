import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// The device panel's exclusion note, taken from app.js as written (app.js is
// not a module), with stand-ins for what it calls.
const app = readFileSync(fileURLToPath(new URL("../assets/app.js", import.meta.url)), "utf8");
const fn = (name) => {
  const m = app.match(new RegExp(`\\nfunction ${name}\\([^]*?\\n\\}\\n`));
  assert.ok(m, `${name} not found in app.js`);
  return m[0];
};
const ledgerExclusions = new Function("exclList", "esc", "KO",
  fn("sentence") + fn("ledgerExclusions") + "return ledgerExclusions;")(
  (h) => h.exclusions,
  (s) => String(s),
  { reachLabel: () => "Not probed", REACH: {} },
);

test("the exclusion note keeps the target and the reason apart", () => {
  const html = ledgerExclusions({ exclusions: [{ id: 2, origin: "operator", reach: "no-probe", target: "00:00:5e:00:53:05", reason: "Lab storage" }] }, false);
  assert.match(html, /Set by an operator for 00:00:5e:00:53:05\. Reason: Lab storage\./);
  assert.doesNotMatch(html, / on 00:00:5e/);
});

test("the exclusion note does not double a reason's own period, and omits a missing reason", () => {
  const html = ledgerExclusions({ exclusions: [
    { id: 3, origin: "controller", reach: "no-probe", target: "192.0.2.5", reason: "Honeypot." },
    { id: 4, origin: "operator", reach: "no-probe", target: "192.0.2.6" },
  ] }, false);
  assert.match(html, /Set by the controller for 192\.0\.2\.5\. Reason: Honeypot\. /);
  assert.doesNotMatch(html, /Honeypot\.\./);
  assert.match(html, /Set by an operator for 192\.0\.2\.6\. <a /);
  assert.doesNotMatch(html, /192\.0\.2\.6\.[^<]*Reason/);
});
