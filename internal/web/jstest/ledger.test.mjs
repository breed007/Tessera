// Tests for internal/web/assets/ledger.js, run by CI with `node --test
// internal/web/jstest`. The file has no DOM dependencies; it is evaluated in a
// bare context and read from globalThis. Data is synthetic (RFC 5737, RFC 7042,
// made-up names and models).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const SRC = readFileSync(fileURLToPath(new URL("../assets/ledger.js", import.meta.url)), "utf8");
const ctx = {};
vm.runInNewContext(SRC, ctx);
const L = ctx.TesseraLedger;

const T1 = "2026-08-14T09:00:00Z";
const T2 = "2026-12-08T10:00:00Z";
const src = (source, value, agrees, extra) => ({ source, value, agrees, count: 1, confidence: 80, first_seen: T1, last_seen: T2, ...extra });

const nas = () => ({
  family: "compute",
  host: { stable_id: "mac:00:00:5e:00:53:12", display_name: "Basement store", device_class: "NAS", model: "ES-410", confidence: 82, first_seen: T1 },
  interfaces: [{ mac: "00:00:5e:00:53:12", oui_vendor: "Example Storage", is_randomized: false }],
  addresses: [{ ip: "192.0.2.12", state: "active", last_seen: T2 }],
  services: [{ port: 443, proto: "tcp", banner: "HTTPS", source: "active_tcp", last_seen: T2 }],
  changes: [{ at: T2, kind: "ip", from: "192.0.2.11", to: "192.0.2.12" }],
  claims: [
    { kind: "kind", value: "NAS", by: "passive_mdns", confidence: 82, last_seen: T2, sources: [src("passive_mdns", "NAS", true), src("unifi", "NAS", true), src("fingerbank", "router / gateway", false)],
      conflict: { attribute: "device_class", value_a: "NAS", source_a: "unifi", value_b: "router / gateway", source_b: "fingerbank", identity: true } },
    { kind: "model", value: "ES-410", by: "unifi", confidence: 70, last_seen: T2, sources: [src("unifi", "ES-410", true), src("passive_mdns", "ES-420", false)],
      conflict: { attribute: "model", value_a: "ES-410", source_a: "unifi", value_b: "ES-420", source_b: "passive_mdns", identity: true } },
    { kind: "vendor", value: "Example Storage", by: "unifi", confidence: 90, sources: [src("unifi", "Example Storage", true)] },
    { kind: "os", value: "", confidence: 0, sources: [] },
    { kind: "identity", value: "00:00:5e:00:53:12", detail: "mac", confidence: 90, first_seen: T1, last_seen: T2, sources: [src("unifi", "00:00:5e:00:53:12", true), src("passive_arp", "00:00:5e:00:53:12", true)] },
    { kind: "name", value: "Basement store", by: "manual", confidence: 100, last_seen: T2, sources: [src("manual", "Basement store", true), src("passive_dhcp", "store-01", false)] },
    { kind: "address", value: "192.0.2.12", detail: "active", last_seen: T2, sources: [src("unifi", "192.0.2.12", true)] },
    { kind: "address", value: "192.0.2.11", detail: "stale", sources: [src("passive_arp", "192.0.2.11", true)] },
  ],
});

test("every claim says where it came from in plain words", () => {
  const d = nas();
  const why = (k) => L.whyLine(d.claims.find((c) => c.kind === k), { interfaces: d.interfaces });
  assert.match(why("kind"), /^From its mDNS announcements, confirmed by the UniFi controller\. Last said on Dec 8, 2026\.$/);
  assert.match(why("identity"), /^Its hardware address, seen by the UniFi controller and ARP traffic\. Same device since Aug 14, 2026\.$/);
  assert.equal(why("name"), "You set this on Dec 8, 2026.");
  assert.equal(why("os"), "No source has said what it runs.");
  assert.match(L.whyLine(d.claims[6], {}), /^In use now\. Seen by the UniFi controller, last on Dec 8, 2026\.$/);
});

test("an inferred claim says so and points at its rules", () => {
  const c = { kind: "kind", value: "camera", by: "inferred", rules: ["vendor:camera-maker"], confidence: 40, sources: [] };
  assert.match(L.whyLine(c, {}), /^Inferred from what Tessera has seen; no source states it directly\. The rules that matched are listed\.$/);
  const html = L.render({ host: { device_class: "camera" }, claims: [c] }, { mode: "aside" });
  assert.match(html, /<code class="rule-chip">vendor:camera-maker<\/code>/);
  assert.match(html, /Medium confidence/);
});

test("an unknown maker says why rather than guessing", () => {
  const c = { kind: "vendor", value: "", sources: [] };
  assert.match(L.whyLine(c, { interfaces: [{ mac: "00:00:5e:00:53:21", is_randomized: true }] }), /randomized/);
  assert.match(L.whyLine(c, { interfaces: [] }), /has not seen its hardware address/);
  assert.equal(L.whyLine({ kind: "vendor", value: "Example Optics", by: "oui_registry", sources: [] }, {}), "The maker registered for its hardware address.");
});

test("an address-keyed identity warns that a move looks like a new device", () => {
  const c = { kind: "identity", value: "198.51.100.7", detail: "ip", first_seen: T1, sources: [] };
  assert.match(L.whyLine(c, {}), /a new address will look like a new device/);
  const udn = { kind: "identity", value: "udn:00000000-0000-4000-8000-000000000001", detail: "udn", sources: [] };
  assert.equal(L.claimValue(udn), "00000000-0000-4000-8000-000000000001");
});

test("disagreements are sentences at the top, identity first", () => {
  const d = nas();
  const cs = L.conflicts(d.claims);
  assert.equal(cs.length, 2);
  assert.equal(L.conflictTitle(cs), "Sources disagree about 2 things.");
  assert.equal(L.conflictTitle([cs[1]]), "Two sources disagree about its model.");
  assert.equal(L.conflictSentence(cs[1]),
    "According to the UniFi controller, its model is “ES-410”; according to its mDNS announcements, “ES-420”. Tessera shows “ES-410”.");
  assert.match(L.conflictSentence(cs[0]), /^According to the UniFi controller, it is “NAS”; according to Fingerbank, “router \/ gateway”\./);

  const html = L.render(d, { mode: "full", conflictActions: () => "<button>settle</button>" });
  const top = html.indexOf('class="finding"');
  assert.ok(top > 0 && top < html.indexOf("Why Tessera thinks so"), "the disagreement comes before the claims");
  assert.equal((html.match(/<button>settle<\/button>/g) || []).length, 2, "each disagreement can be settled");
  assert.equal((html.match(/class="disputed"/g) || []).length, 2, "each disputed claim is marked in words");
});

test("a source that differs without an open conflict is still shown", () => {
  const d = nas();
  const html = L.render(d, { mode: "aside" });
  assert.match(html, /Also said: “store-01” \(DHCP\)\./);
  // Every claim lists its sources with what, how often, how sure and when.
  assert.match(html, /<b>Fingerbank<\/b> said “router \/ gateway” <span class="differs">\(differs\)<\/span>, once, confidence 80, last on <time datetime="2026-12-08T10:00:00Z">Dec 8, 2026<\/time>/);
});

test("the aside shows the current address and leaves history to the full ledger", () => {
  const d = nas();
  const aside = L.render(d, { mode: "aside", titleId: "sel-title" });
  assert.match(aside, /<h2 id="sel-title" tabindex="-1">Basement store<\/h2>/);
  assert.match(aside, /1 earlier address in the full ledger\./);
  assert.doesNotMatch(aside, /Earlier address/);
  assert.doesNotMatch(aside, /<h3>History<\/h3>/);

  const full = L.render(d, { mode: "full" });
  assert.match(full, /<th scope="row">Earlier address<\/th>/);
  assert.match(full, /<h3>Listening<\/h3>/);
  assert.match(full, /Address changed from <b>192\.0\.2\.11<\/b> to <b>192\.0\.2\.12<\/b>\./);
  assert.match(full, /First seen\./);

  const moved = L.render(d, { mode: "aside", address: "192.0.2.11" });
  assert.match(moved, /<p class="addr">192\.0\.2\.11, now at 192\.0\.2\.12<\/p>/);
});

test("a device Tessera cannot identify says so and does not guess", () => {
  const d = { host: { stable_id: "ip:198.51.100.40" }, addresses: [{ ip: "198.51.100.40", state: "active" }],
    claims: [{ kind: "kind", value: "", sources: [] }, { kind: "model", value: "", sources: [] }] };
  assert.equal(L.identified(d), false);
  const html = L.render(d, { mode: "aside", canEdit: true });
  assert.match(html, /<h2 id="ledger-title" tabindex="-1">Not yet identified<\/h2>/);
  assert.match(html, /It will not guess\. If you know, name it\./);
  assert.match(html, /<h3>What Tessera has<\/h3>/);
  assert.match(html, /<span class="val none">Unknown<\/span>/);
});

test("values from the network are escaped", () => {
  const d = nas();
  d.host.display_name = '<img src=x onerror="alert(1)">';
  d.claims[1].sources[1].value = "<script>";
  d.claims[1].conflict.value_b = "<b>bold</b>";
  const html = L.render(d, { mode: "full" });
  assert.doesNotMatch(html, /<img src=x/);
  assert.doesNotMatch(html, /<script>/);
  assert.doesNotMatch(html, /“<b>bold<\/b>”/);
});

test("the confidence meter is labeled and never the only carrier", () => {
  const html = L.render(nas(), { mode: "aside" });
  assert.match(html, /High confidence<\/span><span class="meter" role="img" aria-label="Confidence 82 out of 100"/);
  assert.equal(L.confLabel(39), "low");
  assert.equal(L.confLabel(40), "medium");
  assert.equal(L.confLabel(70), "high");
});

test("a correction sends only what changed, and an emptied field is handed back", () => {
  // Changing only the kind leaves the model alone.
  assert.deepEqual({ ...L.correction({ device_class: ["NAS", "printer"], model: ["ES-410", "ES-410"] }) }, { device_class: "printer" });
  // Clearing a field asks the server to retract the operator's value rather
  // than record an empty one.
  const cleared = L.correction({ device_class: ["printer", "  "], model: ["ES-410", "ES-999"] });
  assert.equal(cleared.model, "ES-999");
  assert.deepEqual([...cleared.clear], ["device_class"]);
  assert.equal("device_class" in cleared, false);
  // Whitespace-only edits are no change at all.
  assert.equal(L.correction({ display_name: ["Basement store", " Basement store "] }), null);
  // Filling an empty field sets it.
  assert.deepEqual({ ...L.correction({ model: ["", "ES-1"] }) }, { model: "ES-1" });
});

test("a clear that found nothing of the operator's does not claim to hand anything back", () => {
  const only = { clear: ["model"] };
  assert.equal(L.clearResult(only, { cleared: 2 }, "Correction saved"), "Handed back to the sources");
  assert.doesNotMatch(L.clearResult(only, { cleared: 0 }, "Correction saved"), /Handed back/);
  assert.match(L.clearResult(only, {}, "Correction saved"), /^Nothing to hand back/);
  const mixed = { model: "ES-1", clear: ["device_class"] };
  assert.equal(L.clearResult(mixed, { cleared: 1 }, "Correction saved"), "Correction saved");
  assert.match(L.clearResult(mixed, { cleared: 0 }, "Correction saved"), /^Correction saved\. Nothing to hand back/);
  assert.equal(L.clearResult({ model: "ES-1" }, {}, "Correction saved"), "Correction saved");
  assert.match(L.clearResult(only, { cleared: 1, cleared_shared: true }, "x"), /^Handed back to the sources\. It was set on an identifier other devices share/);
});

test("a clear of two fields reports each one as it is", () => {
  const two = { clear: ["device_class", "model"] };
  assert.equal(L.clearResult(two, { cleared: 1, handed_back: ["model"] }, "Correction saved"),
    "Handed back to the sources: the model. Nothing to hand back for the kind: you had not set it");
  assert.equal(L.clearResult(two, { cleared: 2, handed_back: ["device_class", "model"] }, "Correction saved"),
    "Handed back to the sources");
  assert.equal(L.clearResult(two, { cleared: 0, handed_back: [] }, "Correction saved"),
    "Nothing to hand back for the kind and the model: you had not set them, so the sources' answer stays");
  const mixed = { display_name: "Bench", clear: ["device_class", "model"] };
  assert.equal(L.clearResult(mixed, { cleared: 1, handed_back: ["device_class"] }, "Correction saved"),
    "Correction saved. Nothing to hand back for the model: you had not set it");
});

test("a held value with no source on record never reads as undefined", () => {
  const line = L.whyLine({ kind: "model", value: "Desk Hub 4", by: "", sources: [] }, {});
  assert.doesNotMatch(line, /undefined/);
  assert.match(line, /source/);
});

test("a claim with no meter says why", () => {
  const row = (c) => L.render({ host: { device_class: "x" }, claims: [c] }, { mode: "aside" });
  assert.match(row({ kind: "kind", value: "printer", by: "manual", confidence: 100, sources: [] }), /<span class="conf-words">Set by you<\/span>/);
  assert.doesNotMatch(row({ kind: "kind", value: "printer", by: "manual", confidence: 100, sources: [] }), /class="meter"/);
  assert.match(row({ kind: "kind", value: "server", by: "inferred", rules: ["port:ssh"], confidence: 0, sources: [] }), /No confidence figure for this inference/);
  assert.match(row({ kind: "kind", value: "NAS", by: "unifi", confidence: 0, sources: [] }), /Confidence has faded: the evidence is old/);
});

test("each source disclosure names its claim for screen readers", () => {
  const html = L.render(nas(), { mode: "aside" });
  assert.match(html, /<summary>3 sources<span class="sr-only"> for kind<\/span><\/summary>/);
  assert.match(html, /<summary>1 source<span class="sr-only"> for operating system<\/span><\/summary>|<summary>1 source<span class="sr-only"> for maker<\/span><\/summary>/);
});
