// Tests for internal/web/assets/keepout.js, run by CI with `node --test
// internal/web/jstest`. The file has no DOM dependencies; it is evaluated in
// a bare context and read from globalThis. Data is synthetic (RFC 5737,
// RFC 7042, made-up names).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const load = (name, global) => {
  const ctx = {};
  vm.runInNewContext(readFileSync(fileURLToPath(new URL(`../assets/${name}`, import.meta.url)), "utf8"), ctx);
  return ctx[global];
};
const K = load("keepout.js", "TesseraKeepOut");
const M = load("mosaic.js", "TesseraMosaic");
const C = load("changes.js", "TesseraChanges");

const NOW = Date.parse("2026-12-10T12:00:00Z");
const ex = (over) => ({
  id: 4, target: "192.0.2.10", kind: "ip", reach: "no-probe", origin: "operator", state: "active",
  created_at: "2026-12-01T12:00:00Z", created_by: "ada", covers_count: 0, covers: [], ...over,
});
const dev = (name, ip, extra) => ({ stable_id: "mac:00:00:5e:00:53:" + ip.split(".")[3], name, ip, ...extra });

test("every screen names a reach the same way", () => {
  // The mosaic's tile labels and the changes view use the lower-case form
  // in the middle of a sentence.
  assert.equal(M.FLAG_LABEL["no-probe"], K.reachLabel("no-probe", true));
  assert.equal(M.FLAG_LABEL["no-alert"], K.reachLabel("no-alert", true));
  const added = (reach) => C.describe({ kind: "exclusion_added", target: "192.0.2.10", old: "operator", new: reach }).text;
  assert.equal(added("no-probe"), "192.0.2.10 is now kept out of probing.");
  assert.equal(added("no-alert"), "192.0.2.10 is now kept out of alerts.");
  assert.equal(added("hidden"), "192.0.2.10 is now hidden.");
  const ev = (kind) => C.describe({ kind, target: "192.0.2.10", old: "operator", new: "no-probe" }).text;
  assert.equal(ev("exclusion_ended"), "The exclusion on 192.0.2.10 was ended early; it is no longer kept out of probing.");
  assert.equal(ev("exclusion_renewed"), "The exclusion on 192.0.2.10 was renewed; it is kept out of probing again.");
});

test("a device's mark folds its exclusions into one phrase", () => {
  assert.equal(K.markText([]), "");
  assert.equal(K.markText([{ reach: "no-probe" }]), "Kept out of probing");
  assert.equal(K.markText([{ reach: "no-alert" }]), "Kept out of alerts");
  assert.equal(K.markText([{ reach: "no-alert" }, { reach: "no-probe" }]), "Kept out of probing and alerts");
  assert.equal(K.markText([{ reach: "no-probe" }, { reach: "hidden" }]), "Hidden");
});

test("the mark's tooltip names the exclusion and reason, or the last-known address", () => {
  const why = K.markWhy([
    { id: 3, reach: "no-alert", target: "192.0.2.0/28", reason: "lab bench" },
    { id: 9, reach: "no-probe", target: "00:00:5e:00:53:01", via: "last-known-address", reason: "Not probed: 192.0.2.10 was last held by 00:00:5e:00:53:01, which exclusion 9 keeps out of probing" },
  ]);
  assert.equal(why, "Kept out of alerts by exclusion 3 on 192.0.2.0/28: lab bench\nKept out of probing: Not probed: 192.0.2.10 was last held by 00:00:5e:00:53:01, which exclusion 9 keeps out of probing");
});

test("an option to choose says plainly that no probes are sent", () => {
  assert.equal(K.reachChoice("no-probe"), "Kept out of probing: Tessera sends it nothing, but still hears it and lists it.");
  assert.match(K.createFormHTML(), /value="no-probe" checked/);
  assert.match(K.introText([]), /no probes are sent/);
});

test("a range says its size, and an address search finds the ranges that cover it", () => {
  assert.equal(K.kindText(ex({ kind: "cidr", target: "192.0.2.0/28" })), "Range of 16 addresses");
  assert.equal(K.kindText(ex({ kind: "mac", target: "00:00:5e:00:53:01" })), "Hardware address");
  assert.ok(K.cidrContains("192.0.2.0/28", "192.0.2.15"));
  assert.ok(!K.cidrContains("192.0.2.0/28", "192.0.2.16"));
  assert.ok(K.cidrContains("0.0.0.0/0", "203.0.113.9"));
  const rows = [
    ex({ id: 1, kind: "cidr", target: "192.0.2.0/28", reason: "lab bench" }),
    ex({ id: 2, kind: "mac", target: "00:00:5e:00:53:01", addresses: ["198.51.100.7"] }),
    ex({ id: 3, target: "203.0.113.4", reason: "fragile camera" }),
  ];
  assert.deepEqual(K.filter(rows, { q: "192.0.2.3" }).map((x) => x.id), [1]);
  assert.deepEqual(K.filter(rows, { q: "198.51.100.7" }).map((x) => x.id), [2]);
  assert.deepEqual(K.filter(rows, { q: "fragile" }).map((x) => x.id), [3]);
  assert.deepEqual(K.filter(rows, { kind: "mac" }).map((x) => x.id), [2]);
  assert.deepEqual(K.filter(rows, { reach: "hidden" }).map((x) => x.id), []);
});

test("the list puts suggestions first, then what is in effect, then what ended", () => {
  const rows = [
    ex({ id: 1, state: "expired", expires_at: "2026-12-05T12:00:00Z" }),
    ex({ id: 2 }),
    ex({ id: 3, origin: "suggested", state: "pending", target: "192.0.2.66", created_by: "decoy-heuristic" }),
  ];
  const html = K.listHTML(rows, {}, true, NOW);
  const order = [...html.matchAll(/<h2 id="ko-s-(\w+)">([^<]*)</g)].map((m) => [m[1], m[2]]);
  assert.deepEqual(order, [["pending", "1 suggestion waiting for you"], ["active", "1 exclusion in effect"], ["expired", "1 exclusion ended"]]);
});

test("each origin gets the actions it allows", () => {
  const op = K.rowHTML(ex(), true, NOW);
  assert.match(op, /data-ko="edit"/);
  assert.match(op, /data-ko="end"/);
  assert.match(op, /data-ko="remove"/);
  const ctl = K.rowHTML(ex({ origin: "controller", created_by: "controller:unifi" }), true, NOW);
  assert.doesNotMatch(ctl, /data-ko=/);
  assert.match(ctl, /Declared as a honeypot by the controller/);
  assert.match(ctl, /Change or remove it on the controller/);
  const sug = K.rowHTML(ex({ origin: "suggested", state: "pending" }), true, NOW);
  assert.match(sug, /data-ko="approve"/);
  assert.match(sug, /data-ko="dismiss"/);
  assert.doesNotMatch(sug, /data-ko="edit"/);
  assert.match(sug, /Not in effect yet/);
  // An approved suggestion can be edited (its reason) and removed, not ended.
  const auto = K.rowHTML(ex({ origin: "suggested", state: "active", approved_by: "auto_exclude_suspected_decoys" }), true, NOW);
  assert.match(auto, /applied automatically/);
  assert.doesNotMatch(auto, /data-ko="end"/);
  assert.doesNotMatch(auto, /name="ends"/);
  // An ended exclusion can be renewed from its edit form.
  const ended = K.rowHTML(ex({ state: "expired", expires_at: "2026-12-05T12:00:00Z" }), true, NOW);
  assert.match(ended, /Ended Dec 5, 2026/);
  assert.match(ended, /Leave it ended/);
  assert.doesNotMatch(ended, /data-ko="end"/);
});

test("a viewer gets the list without a single write control", () => {
  const rows = [ex(), ex({ id: 5, origin: "suggested", state: "pending" })];
  const html = K.listHTML(rows, {}, false, NOW);
  assert.doesNotMatch(html, /<button[^>]*data-ko=|<form/);
  assert.match(K.listHTML([], {}, false, NOW), /An operator or admin can add one/);
  assert.match(K.listHTML([], {}, true, NOW), /data-ko="add"/);
  const acc = K.acceptedHTML([{ stable_id: "mac:00:00:5e:00:53:01", host: "nas", proto: "tcp", port: 23, accepted_at: "2026-12-01T12:00:00Z" }], false, NOW);
  assert.doesNotMatch(acc, /data-acc=/);
});

test("coverage names the devices, and says what an empty target still does", () => {
  const two = ex({ kind: "cidr", target: "192.0.2.0/28", covers_count: 3, covers: [dev("nas", "192.0.2.4"), dev("", "192.0.2.5")] });
  const html = K.coversHTML(two);
  assert.match(html, /Applies to 3 devices: <button[^>]*data-open="mac:00:00:5e:00:53:4">nas<\/button> \(192\.0\.2\.4\), <button[^>]*>192\.0\.2\.5<\/button>, and 1 more\./);
  assert.match(K.coversHTML(ex({ state: "pending", covers_count: 1, covers: [dev("cam", "192.0.2.9")] })), /Would apply to 1 device/);
  assert.match(K.coversHTML(ex()), /No device is at this address now/);
  assert.match(K.coversHTML(ex({ kind: "mac", target: "00:00:5e:00:53:01" })), /It applies as soon as one appears/);
  assert.match(K.coversHTML(ex({ state: "expired" })), /no longer applies/);
  const via = K.coversHTML(ex({ kind: "mac", covers_count: 1, covers: [dev("phone", "192.0.2.20", { via: "last-known-address" })], addresses: ["192.0.2.20"] }));
  assert.match(via, /only because it holds an address the excluded device last held/);
  assert.match(via, /Last held 192\.0\.2\.20/);
});

test("reasons and names are escaped", () => {
  const html = K.rowHTML(ex({ reason: '<img src=x onerror="1">', covers_count: 1, covers: [dev("<script>x</script>", "192.0.2.4")] }), true, NOW);
  assert.doesNotMatch(html, /<img|<script/);
  assert.match(html, /&lt;img src=x onerror=&quot;1&quot;&gt;/);
});

test("ends reads as a date with the days left", () => {
  assert.equal(K.endsText(null, NOW), "Never ends");
  assert.equal(K.endsText("2026-12-17T12:00:00Z", NOW), "Ends Dec 17, 2026, in 7 days");
  assert.equal(K.endsText("2026-12-10T18:00:00Z", NOW), "Ends Dec 10, 2026, within a day");
  assert.equal(K.endsText("2026-12-09T12:00:00Z", NOW), "Ended Dec 9, 2026");
});

test("the rail counts what is in effect and what waits for review", () => {
  assert.equal(K.countText([]), "");
  assert.equal(K.countText([ex(), ex({ state: "expired" })]), "1");
  assert.equal(K.countText([ex(), ex({ state: "pending" }), ex({ state: "pending" })]), "1, 2 to review");
});

test("an accepted finding says what it hides now, or that the port is closed", () => {
  const open = { stable_id: "mac:00:00:5e:00:53:01", host: "console", ip: "192.0.2.30", proto: "tcp", port: 23, note: "lab console",
    accepted_by: "token:ops", accepted_at: "2026-12-01T12:00:00Z", finding: { title: "Telnet", severity: "high", detail: "Plaintext remote shell" } };
  const html = K.acceptedRowHTML(open, true, NOW);
  assert.match(html, /<h2 class="ko-h">Telnet \(tcp\/23\) <span class="ko-sev">high severity<\/span><\/h2>/);
  assert.match(html, /Accepted by the API token ops on Dec 1, 2026\. Never ends\./);
  assert.match(html, /data-acc="withdraw"/);
  const closed = K.acceptedRowHTML({ ...open, finding: undefined }, true, NOW);
  assert.match(closed, /Port tcp\/23/);
  assert.match(closed, /applies again if it reopens/);
  const gone = K.acceptedRowHTML({ ...open, host: "", finding: undefined }, true, NOW);
  assert.match(gone, /no longer in the inventory/);
  assert.match(K.acceptedHTML([], true, NOW), /accept it from Security findings with a reason/);
});

test("the accept form asks for a reason", () => {
  const f = K.acceptFormHTML(2, "Telnet on console");
  assert.match(f, /name="note" required/);
  assert.match(f, /aria-label="Accept Telnet on console"/);
  assert.match(f, /Accept finding/);
});
