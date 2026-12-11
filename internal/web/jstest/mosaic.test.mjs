// Tests for internal/web/assets/mosaic.js, run by CI with `node --test
// internal/web/jstest`. The file has no DOM dependencies; it is evaluated in a
// bare context and read from globalThis. Data is synthetic (RFC 5737, RFC 7042).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const SRC = readFileSync(fileURLToPath(new URL("../assets/mosaic.js", import.meta.url)), "utf8");
const ctx = {};
vm.runInNewContext(SRC, ctx);
const M = ctx.TesseraMosaic;

const bed = () => Array.from({ length: 256 }, (_, i) => ({ ip: `192.0.2.${i}`, state: i === 0 ? "network" : i === 255 ? "broadcast" : "free" }));
const nas = { ip: "192.0.2.12", state: "active", family: "compute", name: "Basement NAS", device_class: "NAS", flags: ["conflict", "identity-conflict"], mac: "00:00:5e:00:53:12" };

test("every state has its own tile class", () => {
  assert.equal(M.tileClass({ ip: "192.0.2.0", state: "network" }), "tile free netedge");
  assert.equal(M.tileClass({ ip: "192.0.2.9", state: "free" }), "tile free");
  assert.equal(M.tileClass({ ip: "192.0.2.9", state: "free", flags: ["no-probe"] }), "tile free excluded");
  assert.equal(M.tileClass({ ip: "192.0.2.9", state: "stale", family: "media", flags: ["new"] }), "tile f-media stale new");
  assert.equal(M.tileClass({ ip: "192.0.2.9", state: "reserved" }), "tile f-unknown reserved");
  assert.equal(M.tileClass(nas), "tile f-compute conflict");
  // Sources that disagree only about the name do not chip the tile.
  assert.equal(M.tileClass({ ip: "192.0.2.13", state: "active", family: "compute", flags: ["conflict"] }), "tile f-compute");
  assert.equal(M.tileClass({ ip: "192.0.2.77", state: "active", family: "decoy", flags: ["no-probe", "decoy"] }), "tile f-decoy decoy excluded");
  // A hidden device: no family comes back, so it is an unglazed cut tile.
  assert.equal(M.tileClass({ ip: "192.0.2.20", state: "active", flags: ["hidden", "no-probe", "no-alert"] }), "tile f-unknown excluded");
});

test("a tile's label says address, name, family, state and marks", () => {
  assert.equal(M.tileLabel(nas), "192.0.2.12, Basement NAS, servers, VMs and storage, in use, sources disagree about what it is");
  assert.equal(M.tileLabel({ ip: "192.0.2.13", state: "active", family: "compute", name: "Spare", flags: ["conflict"] }),
    "192.0.2.13, Spare, servers, VMs and storage, in use, sources disagree");
  assert.equal(M.tileLabel({ ip: "192.0.2.9", state: "free" }), "192.0.2.9, free");
  assert.equal(M.tileLabel({ ip: "192.0.2.9", state: "free", flags: ["no-probe"] }), "192.0.2.9, free, kept out of probing");
  assert.equal(M.tileLabel({ ip: "192.0.2.0", state: "network" }), "192.0.2.0, network address");
  assert.equal(M.tileLabel({ ip: "192.0.2.30", state: "stale", family: "unknown" }), "192.0.2.30, unnamed, not yet identified, not seen lately");
  assert.equal(M.tileLabel({ ip: "192.0.2.77", state: "active", family: "decoy", name: "Gateway honeypot", flags: ["no-probe", "decoy"] }),
    "192.0.2.77, Gateway honeypot, decoy, in use, kept out of probing");
  const hidden = M.tileLabel({ ip: "192.0.2.20", state: "active", flags: ["hidden", "no-probe", "no-alert"] });
  assert.equal(hidden, "192.0.2.20, hidden device, in use, kept out of probing");
  assert.equal(M.tileLabel({ ip: "192.0.2.31", state: "active", family: "things", name: "Thermostat" }), "192.0.2.31, Thermostat, IoT and VoIP, in use",
    "an initialism keeps its capitals");
});

test("arrow keys move through the bed the way addresses read", () => {
  const n = 256, c = 16;
  assert.equal(M.nextIndex(0, "ArrowLeft", n, c), 0);
  assert.equal(M.nextIndex(15, "ArrowRight", n, c), 16, "right runs on to the next row");
  assert.equal(M.nextIndex(16, "ArrowLeft", n, c), 15);
  assert.equal(M.nextIndex(255, "ArrowRight", n, c), 255);
  assert.equal(M.nextIndex(3, "ArrowUp", n, c), 3);
  assert.equal(M.nextIndex(3, "ArrowDown", n, c), 19);
  assert.equal(M.nextIndex(243, "ArrowDown", n, c), 243);
  assert.equal(M.nextIndex(37, "Home", n, c), 32);
  assert.equal(M.nextIndex(37, "End", n, c), 47);
  assert.equal(M.nextIndex(37, "Home", n, c, true), 0);
  assert.equal(M.nextIndex(37, "End", n, c, true), 255);
  assert.equal(M.nextIndex(5, "PageDown", n, c), 69);
  assert.equal(M.nextIndex(230, "PageDown", n, c), 246, "stops at the last row");
  assert.equal(M.nextIndex(5, "PageUp", n, c), 5);
  assert.equal(M.nextIndex(5, "x", n, c), null);
  // A /29 is one short row; a stacked /22 is one grid of 64 rows.
  assert.equal(M.nextIndex(7, "End", 8, 8), 7);
  assert.equal(M.nextIndex(250, "ArrowDown", 1024, 16), 266, "down crosses into the next bed");
});

test("a bed has one tab stop and a labeled cell per address", () => {
  const entries = bed();
  entries[12] = nas;
  const html = M.bedHTML(entries, { focus: 12, selected: "192.0.2.12", label: "Lab, 192.0.2.0/24" });
  assert.equal((html.match(/role="gridcell"/g) || []).length, 256);
  assert.equal((html.match(/tabindex="0"/g) || []).length, 1);
  assert.match(html, /id="tile-12" class="tile f-compute conflict" data-i="12" tabindex="0" aria-selected="true"/);
  assert.equal((html.match(/role="row"/g) || []).length, 16);
  assert.match(html, /role="grid" aria-label="Lab, 192.0.2.0\/24"/);
  assert.match(html, /<span class="bed-label">\.240<\/span>/);
});

test("a stacked bed labels rows with the last two octets and marks each bed's start", () => {
  const entries = Array.from({ length: 1024 }, (_, i) => ({ ip: `198.18.${4 + (i >> 8)}.${i & 255}`, state: "free" }));
  const html = M.bedHTML(entries, { focus: 0, multiBed: true });
  assert.equal((html.match(/class="bed-row bed-start"/g) || []).length, 3);
  assert.match(html, /<span class="bed-label bed-start">5\.0<\/span>/);
});

test("names are escaped wherever they reach markup", () => {
  const html = M.bedHTML([{ ip: "192.0.2.5", state: "active", family: "unknown", name: '<img src=x onerror="1">' }], { focus: 0 });
  assert.ok(!html.includes("<img"));
  assert.match(html, /&lt;img src=x onerror=&quot;1&quot;&gt;/);
});

test("the list filters by show, family and words, and sorts with empties last", () => {
  const entries = bed();
  entries[12] = nas;
  entries[30] = { ip: "192.0.2.30", state: "stale", family: "unknown", flags: ["new"] };
  entries[200] = { ip: "192.0.2.200", state: "free", flags: ["no-probe"] };
  entries[77] = { ip: "192.0.2.77", state: "active", family: "decoy", name: "Gateway honeypot", flags: ["no-probe", "decoy"] };
  const ips = (xs) => xs.map((e) => e.ip);
  assert.deepEqual(ips(M.filterEntries(entries, { show: "in-use" })), ["192.0.2.12", "192.0.2.30", "192.0.2.77"]);
  assert.equal(M.filterEntries(entries, { show: "all" }).length, 254);
  assert.deepEqual(ips(M.filterEntries(entries, { show: "kept-out" })), ["192.0.2.77", "192.0.2.200"]);
  assert.deepEqual(ips(M.filterEntries(entries, { show: "conflict" })), ["192.0.2.12"]);
  assert.deepEqual(ips(M.filterEntries(entries, { show: "new" })), ["192.0.2.30"]);
  assert.deepEqual(ips(M.filterEntries(entries, { show: "in-use", family: "compute" })), ["192.0.2.12"]);
  assert.deepEqual(ips(M.filterEntries(entries, { show: "in-use", q: "basement 53:12" })), ["192.0.2.12"]);

  const used = M.filterEntries(entries, { show: "in-use" });
  assert.deepEqual(ips(M.sortEntries(used, "name", 1)), ["192.0.2.12", "192.0.2.77", "192.0.2.30"]);
  assert.deepEqual(ips(M.sortEntries(used, "name", -1)), ["192.0.2.77", "192.0.2.12", "192.0.2.30"], "unnamed stays last");
  assert.deepEqual(ips(M.sortEntries(used, "ip", -1)), ["192.0.2.77", "192.0.2.30", "192.0.2.12"]);
  assert.deepEqual(ips(M.sortEntries(used, "state", 1)), ["192.0.2.12", "192.0.2.77", "192.0.2.30"]);
  assert.ok(M.ipNum("192.0.2.10") < M.ipNum("192.0.2.9") === false, "addresses sort as numbers");
});

test("sorting by family puts infrastructure first ascending and last descending", () => {
  const xs = [
    { ip: "192.0.2.3", state: "active", family: "compute" },
    { ip: "192.0.2.4", state: "active", flags: ["hidden", "no-probe", "no-alert"] },
    { ip: "192.0.2.1", state: "active", family: "infra" },
    { ip: "192.0.2.5", state: "active", family: "unknown" },
  ];
  const ips = (ys) => ys.map((e) => e.ip);
  assert.deepEqual(ips(M.sortEntries(xs, "family", 1)), ["192.0.2.1", "192.0.2.3", "192.0.2.5", "192.0.2.4"]);
  assert.deepEqual(ips(M.sortEntries(xs, "family", -1)), ["192.0.2.5", "192.0.2.3", "192.0.2.1", "192.0.2.4"],
    "a hidden device has no family and stays last");
});

test("a rail thumbnail draws a /24's tiles and a wider network's beds", () => {
  const one = M.thumbHTML({ beds: 1, entries: [nas, { ip: "192.0.2.30", state: "stale", family: "things" }] });
  assert.equal((one.match(/<i/g) || []).length, 256);
  assert.match(one, /<i class="f-compute"><\/i>/);
  assert.match(one, /<i class="f-things stale"><\/i>/);
  const wide = M.thumbHTML({ beds: 16, bed_summary: Array.from({ length: 16 }, (_, i) => ({ index: i, in_use: i * 20 })) });
  assert.match(wide, /--side:4/);
  assert.equal((wide.match(/bed-cell/g) || []).length, 16);
  assert.match(wide, /bed-cell l3/);
});

test("a touch on a tile raises no tooltip; a mouse or pen does", () => {
  assert.equal(M.showsTip("touch"), false);
  assert.equal(M.showsTip("mouse"), true);
  assert.equal(M.showsTip("pen"), true);
  // The grid listens for pointer events, which carry the pointer type; a
  // mouseover listener also fires on a tap's compatibility event.
  const app = readFileSync(fileURLToPath(new URL("../assets/app.js", import.meta.url)), "utf8");
  assert.match(app, /grid\.addEventListener\("pointerover"[\s\S]{0,120}MOS\.showsTip\(ev\.pointerType\)/);
  assert.doesNotMatch(app, /grid\.addEventListener\("mouseover"/);
});
