// Tests for internal/web/assets/changes.js, run by CI with `node --test
// internal/web/jstest`. The file has no DOM dependencies; it is evaluated in
// a bare context and read from globalThis. Data is synthetic (RFC 5737,
// RFC 7042, made-up names).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const SRC = readFileSync(fileURLToPath(new URL("../assets/changes.js", import.meta.url)), "utf8");
const ctx = {};
vm.runInNewContext(SRC, ctx);
const C = ctx.TesseraChanges;

const NOW = Date.parse("2026-12-10T12:00:00Z");
const dev = (name, ip, extra) => ({ stable_id: "mac:00:00:5e:00:53:" + ip.split(".")[3], name, ip, family: "compute", online: true, ...extra });
const looked = (groups, total) => ({ window: { basis: "last_looked", since: "2026-12-09T18:00:00Z", after_id: 40 }, last_looked: "2026-12-09T18:00:00Z", cursor: 50, total, groups });
const group = (name, count, items, kinds) => ({ group: name, count, items: items || [], more: 0, kinds: kinds || {} });

test("the sentence names each kind of change with a plain verb", () => {
  const sum = looked([group("appeared", 3), group("left", 1), group("changed", 2)], 6);
  assert.equal(C.sentenceText(sum), "Since you last looked: 3 devices appeared, 1 left, and 2 changed.");
});

test("one device and two phrases read naturally", () => {
  assert.equal(C.sentenceText(looked([group("appeared", 1), group("returned", 2)], 3)), "Since you last looked: 1 device appeared and 2 came back.");
  assert.equal(C.sentenceText(looked([group("left", 1)], 1)), "Since you last looked: 1 device left.");
});

test("the sentence stops at three phrases and counts the rest", () => {
  const sum = looked([group("appeared", 1), group("left", 1), group("returned", 1), group("moved", 1), group("findings", 2)], 6);
  assert.equal(C.sentenceText(sum), "Since you last looked: 1 device appeared, 1 left, 1 came back, and 2 other changes.");
});

test("a collapse released together is one phrase, not one per device", () => {
  const batch = { kind: "device_offline", cause: "held", batch: "2026-12-10T08:00:00.000Z", count: 47, members: [] };
  const sum = looked([group("left", 48, [batch]), group("collectors", 2, [], { collector_collapsed: 1, collector_accepted: 1 })], 50);
  assert.equal(C.sentenceText(sum), "Since you last looked: 1 device left, 47 left together, and 2 collector warnings.");
});

test("the sentence counts devices, not the events about them", () => {
  const changed = { ...group("changed", 4), devices: 1 };
  const moved = { ...group("moved", 3), devices: 2 };
  assert.equal(C.sentenceText(looked([changed, moved], 7)), "Since you last looked: 1 device changed and 2 moved.");
});

test("a flapping collector is one warning", () => {
  assert.equal(C.sentenceText(looked([group("collectors", 1, [], { collector_flapping: 1 })], 1)), "Since you last looked: 1 collector warning.");
});

test("a recovery alone is not a warning", () => {
  assert.equal(C.sentence(looked([group("collectors", 1, [], { collector_recovered: 1 })], 1)), null);
});

test("quiet when nothing changed, and no links", () => {
  const html = C.sentenceHTML(looked([], 0));
  assert.match(html, /Nothing new since you last looked/);
  assert.doesNotMatch(html, /<a /);
  assert.match(C.sentenceHTML({ window: { basis: "first_visit" }, total: 0, groups: [] }), /last 7 days/);
});

test("each phrase links into its group in the changes view", () => {
  const html = C.sentenceHTML(looked([group("appeared", 3), group("disagree", 1)], 4));
  assert.match(html, /<a href="#changes\?group=appeared">3 devices appeared<\/a>/);
  assert.match(html, /<a href="#changes\?group=disagree">1 new disagreement<\/a>/);
  assert.doesNotMatch(html, /→/);
});

test("a first visit says which window it covers", () => {
  const sum = { window: { basis: "first_visit" }, total: 2, groups: [group("appeared", 2)] };
  assert.equal(C.sentenceText(sum), "In the last 7 days: 2 devices appeared.");
  assert.match(C.intro(sum, "last"), /first look/);
});

test("items name the device and link to its ledger", () => {
  const it = { kind: "new_device", at: "2026-12-10T10:00:00Z", stable_id: "mac:00:00:5e:00:53:20", device: dev("Hall camera", "192.0.2.20", { device_class: "camera" }) };
  const html = C.itemHTML(it, NOW);
  assert.match(html, /<button type="button" class="chg-dev" data-id="mac:00:00:5e:00:53:20">Hall camera<\/button> appeared at 192\.0\.2\.20, camera\./);
  assert.match(html, /2 hours ago/);
  assert.match(html, /class="tile f-compute"/);
});

test("a device that is gone is named but not linked", () => {
  const html = C.itemHTML({ kind: "device_offline", at: "2026-12-10T11:00:00Z", stable_id: "mac:00:00:5e:00:53:44" }, NOW);
  assert.match(html, /<b>00:00:5e:00:53:44<\/b> went offline\./);
  assert.doesNotMatch(html, /chg-dev/);
});

test("changes say what changed, from what to what", () => {
  const d = dev("Hall camera", "192.0.2.20");
  assert.equal(C.describe({ kind: "kind_changed", old: "printer", new: "camera", device: d }).text, "was a printer, now a camera.");
  assert.equal(C.describe({ kind: "os_changed", old: "", new: "Linux 6.1", device: d }).text, "now has the operating system Linux 6.1.");
  assert.equal(C.describe({ kind: "ip_changed", old: "192.0.2.19", new: "192.0.2.20", device: d }).text, "moved from 192.0.2.19 to 192.0.2.20.");
  assert.equal(C.describe({ kind: "name_changed", old: "cam-01", new: "Hall camera", device: d }).text, "was called cam-01.");
});

test("collector and exclusion events read as sentences of their own", () => {
  assert.equal(C.describe({ kind: "collector_collapsed", target: "unifi", old: "50", new: "3" }).text,
    "The UniFi controller reported 3 devices, usually 50. Tessera is not marking the others offline while this lasts.");
  assert.match(C.describe({ kind: "exclusion_added", target: "198.51.100.9", old: "controller", new: "no-probe" }).text, /honeypot at 198\.51\.100\.9/);
  assert.match(C.describe({ kind: "exclusion_added", target: "198.51.100.9", old: "suggested", new: "no-probe" }).text, /suspects a decoy/);
  assert.equal(C.describe({ kind: "exclusion_expired", target: "198.51.100.7", new: "no-probe" }).text, "The exclusion on 198.51.100.7 expired; it is no longer kept out of probing.");
});

test("an exclusion on a known device offers the device", () => {
  const html = C.itemHTML({ kind: "exclusion_added", target: "192.0.2.20", old: "operator", new: "no-probe", device: dev("Hall camera", "192.0.2.20") }, NOW);
  assert.match(html, /192\.0\.2\.20 is now kept out of probing\. <button[^>]*>Open Hall camera<\/button>/);
});

test("a batch is one item with its members behind a disclosure", () => {
  const members = [{ kind: "device_offline", stable_id: "mac:00:00:5e:00:53:a1", at: "2026-12-08T10:00:00Z" }];
  const b = { kind: "device_offline", cause: "held", batch: "2026-12-10T08:00:00.000Z", recorded_at: "2026-12-10T08:00:00Z", count: 47, members };
  const html = C.batchHTML(b, NOW, "left");
  assert.match(html, /47 devices left together\./);
  assert.match(html, /<summary>Show the 47 devices<\/summary>/);
  assert.match(html, /data-cause="held" data-batch="2026-12-10T08:00:00.000Z" data-offset="1">Show 46 more/);
});

test("headings put the count in a sentence", () => {
  assert.equal(C.heading(group("appeared", 1)), "1 device appeared");
  assert.equal(C.heading(group("left", 12)), "12 devices went offline");
  assert.equal(C.heading(group("findings", 2)), "2 new findings");
});

test("the view lists groups in order and offers more", () => {
  const sum = looked([
    { group: "left", count: 1, items: [{ kind: "device_offline", stable_id: "mac:00:00:5e:00:53:44" }], more: 0, kinds: {} },
    { group: "appeared", count: 25, items: [{ kind: "new_device", stable_id: "mac:00:00:5e:00:53:20", device: dev("Hall camera", "192.0.2.20") }], more: 24, kinds: {} },
  ], 26);
  const html = C.viewHTML(sum, "last", NOW);
  assert.ok(html.indexOf('id="chg-appeared"') < html.indexOf('id="chg-left"'));
  assert.match(html, /<section class="chg-group" aria-labelledby="chg-appeared"><h2 id="chg-appeared" tabindex="-1">25 devices appeared<\/h2>/);
  assert.match(html, /data-group="appeared" data-cause="" data-batch="" data-offset="1">Show 24 more/);
});

test("the empty state says what to do next", () => {
  const html = C.viewHTML(looked([], 0), "last", NOW);
  assert.match(html, /Nothing changed since you last looked/);
  assert.match(html, /data-range="7d">Show the last 7 days/);
  assert.match(C.viewHTML({ window: { basis: "time" }, groups: [] }, "24h", NOW), /data-range="30d"/);
});

test("names are escaped", () => {
  const html = C.itemHTML({ kind: "new_device", device: dev('<img src=x onerror="1">', "192.0.2.5") }, NOW);
  assert.doesNotMatch(html, /<img/);
});

test("showing a window marks it seen only when it reaches back to the last look", () => {
  assert.equal(C.shouldMarkSeen(looked([], 0)), true);
  const t = (since, last) => ({ window: { basis: "time", since }, last_looked: last });
  assert.equal(C.shouldMarkSeen(t("2026-12-09T00:00:00Z", "2026-12-09T18:00:00Z")), true);
  assert.equal(C.shouldMarkSeen(t("2026-12-09T20:00:00Z", "2026-12-09T18:00:00Z")), false);
});

test("times read as how long ago", () => {
  assert.equal(C.ago("2026-12-10T11:59:30Z", NOW), "just now");
  assert.equal(C.ago("2026-12-10T11:00:00Z", NOW), "an hour ago");
  assert.equal(C.ago("2026-12-09T10:00:00Z", NOW), "yesterday");
  assert.equal(C.ago("2026-12-05T12:00:00Z", NOW), "5 days ago");
});
