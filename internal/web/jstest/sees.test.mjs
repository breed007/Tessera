// Tests for internal/web/assets/sees.js, run by CI with `node --test
// internal/web/jstest`. The file has no DOM dependencies; it is evaluated in
// a bare context beside changes.js and ledger.js, whose words it shares.
// Data is synthetic (RFC 5737, RFC 7042, made-up names).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const ctx = {};
vm.createContext(ctx);
for (const f of ["changes.js", "ledger.js", "sees.js"]) {
  vm.runInContext(readFileSync(fileURLToPath(new URL(`../assets/${f}`, import.meta.url)), "utf8"), ctx);
}
const S = ctx.TesseraSees;
const C = ctx.TesseraChanges;

const NOW = Date.parse("2026-12-10T12:00:00Z");
const iso = (hoursAgo) => new Date(NOW - hoursAgo * 3600000).toISOString().replace(".000Z", "Z");
const when = (t) => `[${t}]`;
const text = (html) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();

const health = (over) => ({
  name: "unifi", state: "ok", last_count: 48, last_at: iso(0.05), baseline: 50, threshold: 25, samples: 12,
  holding_offline: false, reason: "Reported 48 devices; usually 50.", ...over,
});
const cov = (over) => ({
  generated_at: iso(0), rules: [], identity_probes: [], icmp_mode: "datagram",
  collectors: [], cannot_see: [], running: [], history: [], ...over,
});

test("a source's state comes from its health, its history and its status", () => {
  assert.equal(S.sourceState("unifi", health(), null, null, []), "ok");
  assert.equal(S.sourceState("unifi", health({ state: "unreachable" }), null, null, []), "unreachable");
  assert.equal(S.sourceState("unifi", health({ state: "collapsed" }), null, null, []), "collapsed");
  assert.equal(S.sourceState("proxmox", health({ unread: 3, holding_offline: true }), null, null, []), "partial");
  assert.equal(S.sourceState("unifi", health({ state: "learning" }), null, null, []), "learning");
  assert.equal(S.sourceState("unifi", health({ state: "learning", last_at: "0001-01-01T00:00:00Z" }), null, null, []), "waiting");
  // Flapping outranks whatever the newest cycle said.
  assert.equal(S.sourceState("unifi", health(), { flapping: true }, null, []), "flapping");
  // Sources the health tracker does not follow.
  assert.equal(S.sourceState("fingerbank", null, null, { state: "error" }, []), "failed");
  assert.equal(S.sourceState("passive", null, null, null, [{ id: "packet_capture_off" }]), "off");
  assert.equal(S.sourceState("passive", null, null, null, []), "listening");
  for (const st of Object.values(S.STATES)) assert.ok(st.text && st.text[0] === st.text[0].toUpperCase());
});

test("the trend is one sentence about the window", () => {
  const h = { reads: 140, failed: 3, min: 44, max: 51, from: iso(48) };
  assert.equal(S.trendText(h, NOW, when), "Over the last two days it reported between 44 and 51 devices across 140 reads, and 3 reads failed.");
  assert.equal(S.trendText({ ...h, min: 7, max: 7, failed: 0, from: iso(5) }, NOW, when),
    `Since [${iso(5)}] it reported 7 devices every time across 140 reads.`);
  assert.equal(S.trendText({ reads: 0, failed: 4, from: iso(48) }, NOW, when), "Over the last two days, all 4 reads failed.");
  assert.equal(S.trendText({ reads: 1, failed: 0, from: iso(1) }, NOW, when), "", "one read is no trend");
});

test("an unreachable source says when it was last read and what to do", () => {
  const c = cov({
    running: ["unifi"],
    collectors: [health({ state: "unreachable", since: iso(2), holding_offline: true, error: "dial tcp 192.0.2.1:443: connection refused",
      reason: `Could not be read since ${iso(2)}. Devices only it reports are not marked offline until it can be read again.` })],
    history: [{ name: "unifi", reads: 100, failed: 20, min: 47, max: 50, from: iso(48), last_good_at: iso(2.1), last_good_count: 49 }],
  });
  const m = S.sourceModel("unifi", c, [], NOW, when);
  assert.equal(m.stateText, "Cannot be read");
  assert.ok(m.trouble);
  assert.ok(m.lines[0].includes(`since [${iso(2)}]`), "the server's moments are rewritten for the reader");
  assert.ok(m.lines.includes("Last read successfully 2 hours ago, with 49 devices."));
  assert.equal(m.error, "dial tcp 192.0.2.1:443: connection refused");
  assert.ok(m.fix.startsWith("Check that the controller is up"));

  const admin = S.sourcesHTML(c, [], { now: NOW, when, isAdmin: true });
  assert.ok(text(admin).startsWith("The UniFi controller cannot be read. Devices only it reports are not marked offline"));
  assert.ok(admin.includes('href="#settings"'));
  assert.ok(admin.includes("What the source said"));
  const viewer = S.sourcesHTML(c, [], { now: NOW, when, isAdmin: false });
  assert.ok(!viewer.includes('href="#settings"'), "a viewer gets no link into Settings");
  assert.ok(viewer.includes("Settings are open to administrators."));
});

test("the collapse warning explains why devices are not reported gone", () => {
  const c = cov({
    running: ["unifi", "active"],
    collectors: [
      health({ state: "collapsed", last_count: 3, holding_offline: true, since: iso(1),
        reason: `Reported 3 devices against a usual 50. Devices it stopped reporting are not marked offline while this lasts. If the count is still low at ${iso(-47)}, it is taken as the network's real size and those devices are reported offline together.` }),
      health({ name: "active", reason: "Reported 20 devices; usually 20." }),
    ],
  });
  const html = S.sourcesHTML(c, [], { now: NOW, when: () => "a stated time" });
  const t = text(html);
  assert.ok(t.startsWith("The UniFi controller is reporting far fewer devices than usual. Tessera is not marking the devices it stopped reporting offline"));
  assert.ok(html.includes('href="#changes"'), "the warning leads to the changes view");
  assert.ok(t.includes("Reporting far fewer devices than usual"));
  assert.ok(t.includes("Active sweep Working"));
  assert.ok(!t.includes(iso(-47)), "no raw RFC 3339 moment reaches the page");
});

test("partial reads, flapping and recent recoveries each get a sentence", () => {
  const models = [
    S.sourceModel("proxmox:2", cov({ collectors: [health({ name: "proxmox:2", unread: 4, holding_offline: true })] }), [], NOW, when),
    S.sourceModel("dns", cov({ collectors: [health({ name: "dns" })], history: [{ name: "dns", flapping: true, flapping_since: iso(3), reads: 10, failed: 9, min: 5, max: 5, from: iso(48) }] }), [], NOW, when),
    S.sourceModel("dhcp-leases", cov({ collectors: [health({ name: "dhcp-leases", holding_offline: true, hold_until: iso(-20) })] }), [], NOW, when),
  ];
  const w = S.warnings(models);
  assert.equal(w[0], "The Proxmox poller (instance 2) was read only in part. Devices the unread part reported are not marked offline while this lasts.");
  assert.equal(w[1], "The DNS reader keeps failing and recovering.");
  assert.ok(w[2].startsWith("The DHCP lease reader recovered recently."));
  assert.equal(models[0].label, "Proxmox VE (instance 2)");
  assert.ok(models[1].lines.some((l) => l.startsWith(`It has kept failing and recovering since [${iso(3)}].`)));
  // Names in a sentence are the changes view's own.
  for (const n of ["unifi", "dns", "dhcp-leases", "active", "passive"]) assert.equal(S.subject(n), C.collectorName(n));
});

test("every running source gets a row, known ones first", () => {
  const c = cov({ running: ["passive", "fingerbank", "unifi"], collectors: [health({ name: "active" })] });
  assert.deepEqual([...S.sourceNames(c, [{ name: "dns" }])], ["unifi", "dns", "active", "passive", "fingerbank"]);
  const html = S.sourcesHTML(cov({ running: ["passive"], cannot_see: [{ id: "packet_capture_off", reason: "Packet capture is turned off." }] }), [], { now: NOW, when });
  assert.ok(text(html).includes("Packet capture Not capturing"));
  assert.ok(text(html).includes("Packet capture is turned off."));
  assert.ok(text(html).includes("What to do: Capture needs a build with packet capture"));
});

test("with no source at all, the screen says how to add one", () => {
  const admin = S.sourcesHTML(cov(), [], { now: NOW, isAdmin: true });
  assert.ok(admin.includes("Tessera is not reading any source yet"));
  assert.ok(admin.includes('href="#settings"'));
  const viewer = S.sourcesHTML(cov(), [], { now: NOW, isAdmin: false });
  assert.ok(viewer.includes("An administrator turns sources on in Settings."));
  assert.ok(!viewer.includes('href="#settings"'));
  const calm = S.sourcesHTML(cov({ running: ["unifi"], collectors: [health()] }), [], { now: NOW, when });
  assert.ok(calm.includes("Every source is being read."));
});

test("coverage separates the rules that fired from the dead ones, and says why", () => {
  const c = cov({
    running: ["unifi", "passive"],
    rules: [
      { id: "port:ssh", signal: "port", fired: true, hosts: 12, decided: 4, last_fired: iso(1) },
      { id: "banner:openwrt", signal: "banner", fired: true, hosts: 0, decided: 0, last_fired: iso(30) },
      { id: "vendor:sonos", signal: "vendor", fired: true, hosts: 3, decided: 3, last_fired: iso(1) },
      { id: "dhcp:roku", signal: "dhcp", fired: false, hosts: 0, decided: 0 },
      { id: "port:rdp", signal: "port", fired: false, hosts: 0, decided: 0 },
      { id: "hostname:nas", signal: "hostname", fired: false, hosts: 0, decided: 0 },
    ],
    identity_probes: [
      { kind: "sshfp", label: "SSH host key", probe: "SSH key exchange on port 22", fired: false, identifiers: 0, hosts_keyed: 0 },
      { kind: "udn", label: "UPnP device identifier", probe: "unicast SSDP search", fired: true, identifiers: 5, hosts_keyed: 2, last_fired: iso(2) },
    ],
    cannot_see: [{ id: "packet_capture_off", reason: "Packet capture is turned off." }],
  });
  assert.deepEqual(Array.from(S.firedRules(c), (r) => r.id), ["port:ssh", "vendor:sonos", "banner:openwrt"]);
  const dead = S.deadGroups(c);
  assert.deepEqual(Array.from(dead, (g) => g.signal), ["port", "dhcp", "hostname"]);
  assert.equal(dead[0].why, "The active sweep is off here, so these cannot fire. Turning it on in Settings lets them.");
  assert.equal(dead[1].why, "Packet capture is not running here, so these cannot fire until it is.");
  assert.equal(dead[2].why, "");

  const t = text(S.coverageHTML(c, { now: NOW }));
  assert.ok(t.indexOf("What this install cannot see") < t.indexOf("Rules that fired"));
  assert.ok(t.includes("3 rules have fired, of 6."));
  assert.ok(t.includes("banner:openwrt Service banners the active sweep read None now"));
  assert.ok(t.includes("What would change it: Use a build with packet capture"));
  assert.ok(t.includes("No device here has matched these yet."));
  assert.ok(t.includes("SSH host key Read by SSH key exchange on port 22. Never seen. Identity probes run in the active sweep, which is off here."));
  assert.ok(t.includes("5 identifiers seen; 2 devices are known by one."));
  // An install with nothing running yet does not blame the sweep.
  assert.equal(S.blocked("active", cov()), "");
});

test("every cannot-see entry the server sends says what would change it", () => {
  for (const id of ["unprivileged_container", "packet_capture_off", "icmp_off", "icmp_unavailable", "scope_skipped",
    "controller_unreachable", "source_unreadable", "collector_collapsed", "excluded_scope"]) {
    assert.ok(S.CHANGE[id], id);
  }
  const html = S.cannotSeeHTML(cov({ cannot_see: [{ id: "excluded_scope", subject: "203.0.113.0/24", reason: "This range is excluded from probing." }] }));
  assert.ok(html.includes('href="#exclusions"'));
  assert.ok(text(html).startsWith("203.0.113.0/24 This range is excluded from probing."));
  assert.ok(S.cannotSeeHTML(cov()).includes("Nothing Tessera can check about itself is out of view"));
});

const corrections = {
  overrides: 3,
  hosts: [
    { host_id: 7, stable_id: "mac:00:00:5e:00:53:21", display_name: "garage-nas", overrides: [
      { attribute: "device_class", manual: "NAS", manual_at: iso(30), value: "computer", source: "active_tcp", confidence: 60, rules: ["port:smb", "port:ssh"] },
      { attribute: "os_guess", manual: "Linux", manual_at: iso(30), value: "Windows", source: "active_tcp", confidence: 45, rules: ["port:smb"] },
    ] },
    { host_id: 9, stable_id: "mac:00:00:5e:00:53:22", overrides: [
      { attribute: "model", manual: "Model Q", manual_at: iso(2), value: "Model P", source: "unifi", confidence: 80 },
    ] },
  ],
  rules: [
    { rule: "port:smb", source: "active_tcp", overrides: 2, hosts: 1, attributes: ["device_class", "os_guess"] },
    { source: "unifi", overrides: 1, hosts: 1, attributes: ["model"] },
  ],
};

test("an override reads as what you set and what Tessera would say", () => {
  assert.equal(S.overrideText(corrections.hosts[0].overrides[0], true),
    "Kind: you set “NAS”; Tessera would say “computer”, from a TCP probe (rules port:smb and port:ssh), confidence 60.");
  assert.equal(S.overrideText(corrections.hosts[1].overrides[0], true),
    "Model: you set “Model Q”; Tessera would say “Model P”, from the UniFi controller, confidence 80.");
  assert.equal(S.rankText(corrections.rules[0]).line, "Overridden 2 times on 1 device, for kind and operating system, from a TCP probe.");
  assert.equal(S.rankText(corrections.rules[1]).who, "UniFi controller, on its own");
});

test("the corrections screen links each device to its ledger and offers the report", () => {
  const html = S.correctionsHTML(corrections, { when, canEdit: true });
  assert.ok(html.includes('data-open="mac:00:00:5e:00:53:21">garage-nas</button>'));
  assert.ok(html.includes('data-open="mac:00:00:5e:00:53:22">mac:00:00:5e:00:53:22</button>'), "an unnamed device shows its stable id");
  assert.ok(html.includes('href="/api/v1/corrections/report?id=mac%3A00%3A00%3A5e%3A00%3A53%3A21&amp;download=fixture" download'));
  assert.ok(html.includes('&amp;download=issue" download'));
  const t = text(html);
  assert.ok(t.includes("nothing is sent anywhere. Read both files before you post them."));
  assert.ok(t.includes("2 devices, 3 values set by hand."));
  assert.ok(t.indexOf("port:smb") < t.indexOf("UniFi controller, on its own"), "most overridden first, as the server ranks them");
  // No write control: the only buttons open a ledger.
  assert.ok(!/<form|data-acc|method=/.test(html));
  assert.equal((html.match(/<button/g) || []).length, 2);
});

test("with no corrections the screen says how one arrives", () => {
  const html = S.correctionsHTML({ overrides: 0, hosts: [], rules: [] }, { canEdit: true });
  assert.ok(text(html).startsWith("Tessera agrees with every value you have set by hand."));
  assert.ok(html.includes('href="#devices"'));
});

test("names and values from the server are escaped", () => {
  const evil = { overrides: 1, hosts: [{ stable_id: "x", display_name: "<img src=x>", overrides: [
    { attribute: "model", manual: "<b>", value: "\"q\"", source: "unifi", confidence: 1 }] }], rules: [] };
  const html = S.correctionsHTML(evil, { when });
  assert.ok(!html.includes("<img") && !html.includes("<b>"));
  const src = S.sourcesHTML(cov({ running: ["unifi"], collectors: [health({ state: "unreachable", error: "<script>" })] }), [], { now: NOW, when });
  assert.ok(!src.includes("<script>"));
});

test("the cannot-see list writes the server's moments for the reader", () => {
  const html = S.cannotSeeHTML(cov({ cannot_see: [{ id: "source_unreadable", subject: "dhcp-leases",
    reason: `The DHCP lease file could not be read (last tried ${iso(1)}).` }] }), when);
  assert.ok(text(html).startsWith(`The DHCP lease file could not be read (last tried [${iso(1)}]).`));
});

test("a flapping source that just read fine does not repeat its last read", () => {
  const c = cov({ collectors: [health({ name: "dns" })], history: [{ name: "dns", flapping: true, flapping_since: iso(3), reads: 4, failed: 3, min: 5, max: 5, from: iso(48), last_good_at: iso(0.05), last_good_count: 5 }] });
  const m = S.sourceModel("dns", c, [], NOW, when);
  assert.ok(m.lines.some((l) => l.startsWith("Last read ")));
  assert.ok(!m.lines.some((l) => l.startsWith("Last read successfully")));
  const down = S.sourceModel("dns", cov({ collectors: [health({ name: "dns", state: "unreachable" })], history: c.history }), [], NOW, when);
  assert.ok(down.lines.some((l) => l.startsWith("Last read successfully")));
});

test("a viewer is not told they set the values", () => {
  assert.equal(S.overrideText(corrections.hosts[1].overrides[0], false),
    "Model: an operator set “Model Q”; Tessera would say “Model P”, from the UniFi controller, confidence 80.");
  const t = text(S.correctionsHTML(corrections, { when }));
  assert.ok(t.includes("Devices where Tessera disagrees with the operator"));
  assert.ok(!/\byou (set|have set)\b|disagrees with you/.test(t), t);
  const empty = text(S.correctionsHTML({ overrides: 0, hosts: [], rules: [] }));
  assert.ok(empty.startsWith("Tessera agrees with every value set by hand. When an operator corrects"));
  assert.ok(!/\byou\b/.test(empty));
});

test("with no raw error from the server, a source shows none", () => {
  const html = S.sourcesHTML(cov({ running: ["dhcp-leases"], collectors: [health({ name: "dhcp-leases", state: "unreachable", error: "" })] }), [], { now: NOW, when });
  assert.ok(!html.includes("What the source said"));
  assert.ok(text(html).includes("Cannot be read"));
});

const honeypotBlind = (over) => ({
  id: "honeypot_list_unread", subject: "unifi", since: iso(30),
  reason: `The UniFi controller's honeypot list has not been readable since ${iso(30)}. Tessera is keeping the 2 honeypot exclusions it last read, so those addresses are still not probed, but a honeypot added on the controller since then is not excluded until the list can be read again.`,
  detail: "zz-detail: device_guard.decoys was a string", kept: 2, ...over,
});

test("a controller whose honeypot list cannot be read says so, since when, and what to check", () => {
  const b = honeypotBlind();
  assert.equal(S.sourceState("unifi", health(), null, null, [b]), "honeypots");
  assert.equal(S.sourceState("unifi", health({ state: "learning" }), null, null, [b]), "honeypots");
  // A controller that cannot be read at all says that first.
  assert.equal(S.sourceState("unifi", health({ state: "unreachable" }), null, null, [b]), "unreachable");
  // Another source's entry does not touch this one.
  assert.equal(S.sourceState("unifi", health(), null, null, [{ ...b, subject: "other" }]), "ok");

  const c = cov({ running: ["unifi"], collectors: [health()], cannot_see: [b] });
  const m = S.sourceModel("unifi", c, [], NOW, when);
  assert.equal(m.stateText, "Honeypot list unreadable");
  assert.ok(m.trouble);
  assert.ok(m.lines.includes(`The UniFi controller's honeypot list has not been readable since [${iso(30)}]. Tessera is keeping the 2 honeypot exclusions it last read, so those addresses are still not probed, but a honeypot added on the controller since then is not excluded until the list can be read again.`), m.lines.join("\n"));
  assert.match(m.fix, /^Check that the account Tessera signs in with can still read the controller's settings, and whether a controller update moved or changed the honeypot list\./);
  assert.equal(m.error, "zz-detail: device_guard.decoys was a string");

  const page = text(S.sourcesHTML(c, [], { now: NOW, when, isAdmin: true }));
  assert.ok(page.includes("The UniFi controller is read, but its honeypot list is not. Tessera is keeping the honeypot exclusions it last read; a honeypot added on the controller since then is not excluded."), page);
  assert.ok(page.includes("Honeypot list unreadable"));
  assert.ok(page.includes("What to do: Check that the account"));
  assert.ok(page.includes("zz-detail"), "an operator sees what the source said");
  assert.ok(!page.includes("Every source is being read."));
});

test("a viewer's honeypot warning is the plain sentence only", () => {
  // The API strips the detail for a viewer and states no count of kept
  // exclusions; the screen then shows neither.
  const viewerReason = `The UniFi controller's honeypot list has not been readable since ${iso(30)}. Any honeypot exclusions Tessera last read from it stay in place, but a honeypot added on the controller since then is not excluded until the list can be read again.`;
  const c = cov({ running: ["unifi"], collectors: [health()], cannot_see: [honeypotBlind({ detail: undefined, kept: undefined, reason: viewerReason })] });
  const html = S.sourcesHTML(c, [], { now: NOW, when, isAdmin: false });
  assert.ok(text(html).includes("The UniFi controller is read, but its honeypot list is not. Any honeypot exclusions Tessera last read from it stay in place; a honeypot added on the controller since then is not excluded."), text(html));
  assert.ok(text(html).includes(`has not been readable since [${iso(30)}]. Any honeypot exclusions Tessera last read from it stay in place`), text(html));
  assert.ok(!/keeping the \d|no honeypot exclusions/.test(text(html)), "a viewer is told no count");
  assert.ok(!html.includes("What the source said"));
  assert.ok(!html.includes("zz-detail"));
  assert.ok(text(html).includes("Settings are open to administrators."));
});

test("with no honeypot exclusion ever read, the top sentence does not claim any are kept", () => {
  const reason = `The UniFi controller's honeypot list has not been readable since ${iso(30)}. Tessera has no honeypot exclusions from it to keep, so a honeypot set up on the controller is not excluded from probing until the list can be read.`;
  const c = cov({ running: ["unifi"], collectors: [health()], cannot_see: [honeypotBlind({ kept: 0, reason })] });
  const page = text(S.sourcesHTML(c, [], { now: NOW, when, isAdmin: true }));
  assert.ok(page.includes("The UniFi controller is read, but its honeypot list is not. Tessera has no honeypot exclusions from it to keep, so no honeypot on the controller is excluded from probing."), page);
  assert.ok(!page.includes("keeping the honeypot exclusions"), page);
  assert.ok(!page.includes("stay in place"), page);
});

test("the honeypot warning clears when the list reads again", () => {
  const c = cov({ running: ["unifi"], collectors: [health()], cannot_see: [] });
  const m = S.sourceModel("unifi", c, [], NOW, when);
  assert.equal(m.state, "ok");
  assert.ok(!m.lines.some((l) => l.includes("honeypot")));
  assert.ok(text(S.sourcesHTML(c, [], { now: NOW, when })).includes("Every source is being read."));
});

test("the coverage screen lists the unreadable honeypot list and points to sources", () => {
  const html = S.cannotSeeHTML(cov({ cannot_see: [honeypotBlind()] }), when);
  const t = text(html);
  assert.ok(t.includes(`has not been readable since [${iso(30)}]`), t);
  assert.ok(t.includes("What would change it: The sources screen says what to do. Open sources"), t);
  assert.ok(html.includes('href="#sources"'));
});
