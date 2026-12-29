// Tests for internal/web/assets/settings.js, run by CI with `node --test
// internal/web/jstest`. The file has no DOM dependencies; it is evaluated in
// a bare context. Data is synthetic (RFC 5737 addresses, made-up names).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const ctx = {};
vm.createContext(ctx);
vm.runInContext(readFileSync(fileURLToPath(new URL("../assets/settings.js", import.meta.url)), "utf8"), ctx);
const S = ctx.TesseraSettings;

const NOW = Date.parse("2026-12-10T12:00:00Z");
const iso = (hoursAgo) => new Date(NOW - hoursAgo * 3600000).toISOString();
const when = (t) => `[${t}]`;
const text = (html) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").replace(/ ([.,;:?])/g, "$1").trim();
const ids = (list) => Array.from(list, (s) => s.id).join(",");

test("operators and viewers see their own appearance, password and About only", () => {
  assert.equal(ids(S.sectionsFor(false)), "appearance,account,about");
  assert.equal(ids(S.sectionsFor(true)), "appearance,account,scanning,sources,notifications,users,tokens,backup,server,icons,about");
  assert.deepEqual({ ...S.sectionFor("users", false) }, { id: "appearance", refused: "Users" });
  assert.deepEqual({ ...S.sectionFor("users", true) }, { id: "users", refused: "" });
  assert.deepEqual({ ...S.sectionFor("nonsense", true) }, { id: "appearance", refused: "" });
  assert.deepEqual({ ...S.sectionFor(null, false) }, { id: "appearance", refused: "" });
  const nav = S.navHTML("scanning", true);
  assert.match(nav, /href="#settings\?section=scanning" data-section="scanning" aria-current="page"/);
  assert.equal((nav.match(/aria-current/g) || []).length, 1);
  assert.doesNotMatch(S.navHTML("appearance", false), /scanning|users|tokens|backup/);
});

test("each role says what it can see and do, and viewers never see hidden devices", () => {
  assert.match(S.ROLES.viewer.what, /Never sees a hidden device/);
  assert.match(S.ROLES.operator.what, /Never sees Settings or a stored credential/);
  assert.match(S.ROLES.admin.what, /Settings, users, API tokens, and backup and restore/);
  const r = text(S.rolesHTML());
  for (const name of ["Administrator", "Operator", "Viewer"]) assert.ok(r.includes(name));
});

test("scan ranges are counted, and wide new ones are named before saving", () => {
  assert.equal(S.rangeBits("192.0.2.0/24"), 24);
  assert.equal(S.rangeBits("192.0.2.9"), 32);
  assert.equal(S.rangeBits("192.0.2.0/33"), -1);
  assert.equal(S.rangeBits("192.0.2.300/24"), -1);
  assert.equal(S.rangeBits("2001:db8::/64"), -1);
  assert.equal(S.usable(24), 254);
  assert.equal(S.usable(31), 2);
  assert.equal(S.usable(32), 1);

  const c = S.scanCheck("192.0.2.0/24\n198.51.100.7, 198.18.0.0/20 junk 198.18.0.0/15", ["192.0.2.0/24"]);
  assert.deepEqual(Array.from(c.ranges), ["192.0.2.0/24", "198.51.100.7", "198.18.0.0/20"]);
  assert.equal(c.addresses, 254 + 1 + 4094);
  assert.deepEqual(Array.from(c.wide, (w) => w.range), ["198.18.0.0/20"]);
  assert.deepEqual(Array.from(c.bad), ["junk"]);
  assert.deepEqual(Array.from(c.tooWide), ["198.18.0.0/15"]);
  // Already in effect: not asked about again.
  assert.equal(S.scanCheck("198.18.0.0/20", ["198.18.0.0/20"]).wide.length, 0);

  const w = S.scanWarnings(c).join(" ");
  assert.match(w, /junk is not a range/);
  assert.match(w, /198\.18\.0\.0\/15 is wider than a \/16/);
  assert.match(w, /198\.18\.0\.0\/20 is 4,094 addresses.*asks again before it saves/);
  assert.equal(S.scanWarnings(S.scanCheck("192.0.2.0/24", [])).length, 0);
});

test("the scan sentence says what will be probed, or that nothing will", () => {
  const c = S.scanCheck("192.0.2.0/24", []);
  assert.match(S.scanSentence(false, c, 15), /^Scanning is off\. Tessera sends nothing/);
  assert.equal(S.scanSentence(true, c, 15), "Every 15 minutes, Tessera sends gentle, rate-limited probes to 254 addresses in 1 range, except what you keep out with exclusions.");
  assert.match(S.scanSentence(true, c, 60), /^Every 1 hour,/);
  assert.match(S.scanSentence(true, S.scanCheck("", []), 15), /Add at least one range, or turn scanning off/);
});

test("the scanning form starts from the saved values and offers the server's networks", () => {
  const html = S.scanningHTML({
    active_probe_enabled: true, active_probe_subnets: ["192.0.2.0/24"], active_probe_interval_minutes: 45,
    active_probe_tcp_ports: [22, 443], disc_active_icmp: true,
  }, { networks: [{ cidr: "192.0.2.0/24", interface: "eth0", addresses: 254 }, { cidr: "198.51.100.0/24", interface: "eth1", addresses: 254 }] });
  assert.match(html, /<textarea[^>]*id="scan-ranges"[^>]*>192\.0\.2\.0\/24<\/textarea>/);
  assert.match(html, /<option value="45" selected>Every 45 minutes<\/option>/);
  assert.match(html, /data-add-range="198\.51\.100\.0\/24"/);
  assert.doesNotMatch(html, /data-add-range="192\.0\.2\.0\/24"/, "a range already listed is not offered again");
  assert.match(html, /id="disc_active_icmp" name="disc_active_icmp" checked/);
  // Identity probes default on when a document predates them.
  assert.match(html, /id="disc_active_identity" name="disc_active_identity" checked/);
  assert.match(html, /href="#exclusions"/);
});

test("a stored secret is shown as set and never carries its value", () => {
  const set = S.secretHTML("unifi_password", "Password", true, true);
  assert.match(set, /data-state="set"/);
  assert.match(text(set), /Password Set Replace Clear/);
  assert.doesNotMatch(set, /value=/);
  const unset = S.secretHTML("alert_url", "Webhook address", false, true);
  assert.match(unset, /data-state="unset"/);
  assert.match(unset, /type="password"/);
  assert.match(unset, /autocomplete="new-password"/);
  assert.match(S.secretHTML("x", "Key", true, false), /data-state="locked"/);
  // Every secret in the sources form is write-only.
  const flags = { unifi_password_set: true, dns_server_token_set: true, fingerbank_key_set: true, proxmox_tokens_set: [true, false, false, false, false] };
  const src = S.sourcesHTML({ proxmox_instances: [{ base_url: "https://192.0.2.20:8006", auth_mode: "token" }] }, flags, true);
  assert.match(src, /data-secret="proxmox_tokens\.0" data-state="set"/);
  assert.match(src, /data-secret="proxmox_tokens\.1" data-state="unset"/);
  assert.equal((src.match(/class="set-slot hidden"/g) || []).length, 4, "only the configured Proxmox server is shown");
});

test("connection tests answer in a sentence that says what to do", () => {
  assert.equal(S.testSaid({ ok: true, detail: "connected; 42 clients visible" }), "Connected. Connected; 42 clients visible.");
  assert.equal(S.testSaid({ ok: false, error: "dial tcp 192.0.2.1:443: connection refused" }),
    "Could not connect: dial tcp 192.0.2.1:443: connection refused. Check the address and credentials, then test again.");
});

test("the last administrator can be neither removed nor demoted, and you cannot remove yourself", () => {
  const users = [
    { id: 1, username: "ada", role: "admin", created_at: iso(100) },
    { id: 2, username: "otto", role: "operator", created_at: iso(50) },
    { id: 3, username: "vera", role: "viewer", created_at: iso(10) },
  ];
  const ada = S.userLimits(users[0], users, "ada");
  assert.equal(ada.canRemove, false);
  assert.equal(ada.canChangeRole, false);
  assert.match(ada.why, /Make someone else an administrator first/);
  const otto = S.userLimits(users[1], users, "ada");
  assert.equal(otto.canRemove, true);
  assert.equal(otto.canChangeRole, true);

  const two = users.concat([{ id: 4, username: "abe", role: "admin", created_at: iso(5) }]);
  const self = S.userLimits(two[0], two, "ada");
  assert.equal(self.canChangeRole, true);
  assert.equal(self.canRemove, false);
  assert.match(self.why, /cannot remove your own account/);

  const html = S.usersHTML(users, "ada", [], { when });
  const adaRow = html.slice(html.indexOf('id="user-1"'), html.indexOf('id="user-2"'));
  assert.doesNotMatch(adaRow, /data-user-act="remove"|data-user-act="role"/);
  assert.match(adaRow, /data-user-act="password"/);
  assert.match(text(html), /3 accounts, 1 administrator\./);
  // Sorted: administrators first.
  assert.ok(html.indexOf('id="user-1"') < html.indexOf('id="user-2"') && html.indexOf('id="user-2"') < html.indexOf('id="user-3"'));
});

test("names from the server are escaped", () => {
  const html = S.usersHTML([{ id: 9, username: '<img src=x onerror="y">', role: "viewer", created_at: iso(1) }, { id: 1, username: "ada", role: "admin", created_at: iso(1) }], "ada", [{ at: iso(1), username: "<b>", action: "user.create", detail: "<script>" }], { when });
  assert.doesNotMatch(html, /<img|<script>|<td><b>/);
  const tok = S.tokensHTML([{ id: 1, name: "<svg>", role: "viewer", created_at: iso(1), last_used_at: "0001-01-01T00:00:00Z" }], { now: NOW, when });
  assert.doesNotMatch(tok, /<svg>/);
  assert.doesNotMatch(S.tokenMadeHTML({ name: "x", token: '"><script>' }), /<script>/);
});

test("tokens say when they were used and when they end; an expired one says so", () => {
  const tokens = [
    { id: 1, name: "wall display", role: "viewer", created_at: iso(500), created_by: "ada", last_used_at: iso(2) },
    { id: 2, name: "sync job", role: "operator", created_at: iso(500), last_used_at: "0001-01-01T00:00:00Z", expires_at: iso(-240) },
    { id: 3, name: "old script", role: "admin", created_at: iso(900), last_used_at: iso(400), expires_at: iso(24) },
  ];
  assert.equal(S.tokenState(tokens[2], NOW), "expired");
  assert.equal(S.tokenState(tokens[1], NOW), "active");
  assert.equal(S.tokenState(tokens[0], NOW), "active");
  const t = text(S.tokensHTML(tokens, { now: NOW, when }));
  assert.match(t, /wall display Viewer Made \[[^\]]+\] by ada\. Last used \[[^\]]+\]\. Works until revoked\./);
  assert.match(t, /sync job Operator Made \[[^\]]+\]\. Never used\. Works until \[/);
  assert.match(t, /old script Administrator, expired .* Expired \[[^\]]+\]; it no longer works\./);
  assert.match(text(S.tokensHTML([], { now: NOW })), /No tokens yet\. Create one for each thing that reads Tessera/);
  const made = text(S.tokenMadeHTML({ name: "wall display", token: "tsk_00" }));
  assert.match(made, /cannot show it again/);
});

test("restoring names what is replaced, that Tessera restarts, and how to undo it", () => {
  const t = text(S.restoreConfirmHTML("tessera-backup-2026-12-01.db", 3 * 1024 * 1024));
  assert.match(t, /^Replace everything with tessera-backup-2026-12-01\.db\?/);
  assert.match(t, /Every device and its history, the settings, the users and the API tokens/);
  assert.match(t, /\(3\.0 MB\)/);
  assert.match(t, /Tessera restarts to do it/);
  assert.match(t, /brings it up to date for this version/);
  assert.match(t, /\.prev/);
  assert.match(t, /You will be signed out/);
  assert.match(t, /Replace everything and restart Cancel$/);
  assert.match(text(S.backupHTML()), /secret\.key/);
});

// Synthetic restore outcomes, worded the way the server records them.
const RESTORE_STATES = [
  { status: { at: iso(1), outcome: "restored", attempts: 1, repaired: 3, previous: "/srv/t/t.db.prev" }, pending: false },
  { status: { at: iso(1), outcome: "will_retry", reason: "disk_full", message: "There was not enough disk space to prepare the backup.", next: "Free space on the server's disk. Tessera tries again the next time it starts: use Restart Tessera in the Server settings, or cancel the restore here.", detail: "migrating the staged database: database or disk is full (13)", attempts: 2 }, pending: true },
  { status: { at: iso(1), outcome: "rejected", reason: "newer", message: "The backup was made by a newer version of Tessera.", next: "Restore it with that version or a later one.", detail: "staged <db> is newer", attempts: 1 }, pending: false },
  { status: { at: iso(1), outcome: "canceled" }, pending: false },
  { status: { at: iso(1), outcome: "staged" }, pending: true },
];

test("the last restore's result is shown, success and failure alike, with what to do next", () => {
  const [ok, retry, rejected, canceled, waiting] = RESTORE_STATES.map((v) => S.restoreStatusHTML(v, { when }));
  assert.equal(S.restoreStatusHTML(null), "");
  assert.equal(S.restoreStatusHTML({ status: null, pending: false }), "");
  const goneStaged = text(S.restoreStatusHTML({ status: { at: iso(1), outcome: "staged" }, pending: false }, { when }));
  assert.match(goneStaged, /^Last restore: not applied A backup was uploaded \[.+\]\. The uploaded backup is no longer on the server, so nothing is waiting/);

  assert.match(text(ok), /^Last restore: done Restored \[.+\]\. The data in Tessera is now what the backup held\./);
  assert.match(text(ok), /3 rows in the backup pointed at records that no longer existed and were cleaned up/);
  assert.match(text(ok), /kept as \/srv\/t\/t\.db\.prev until the next restore/);
  assert.doesNotMatch(ok, /rs-cancel/);
  const sup = text(S.restoreStatusHTML({ status: { at: iso(1), outcome: "restored", superseded: true, repaired: 3 }, pending: false }, { when }));
  assert.match(sup, /^Last restore: replaced since A backup was restored \[.+\]\. The copy of the data it replaced is no longer beside the database/);
  assert.match(sup, /Tessera now runs on the data from before the restore\.$/);
  assert.doesNotMatch(sup, /now what the backup held|cleaned up|kept as/);
  assert.match(text(ok), /The data in Tessera is now what the backup held/, "a normal restored status keeps its wording");
  const late = text(S.restoreStatusHTML({ status: { at: iso(1), outcome: "restored", unrecorded: true }, pending: false }, { when }));
  assert.match(late, /^Last restore: done The backup was restored, and the data in Tessera is now what it held\. Tessera stopped before it recorded when, so the time shown, \[.+\], is when it noticed\./);

  const r = text(retry);
  assert.match(r, /^Last restore: not applied yet There was not enough disk space/);
  assert.match(r, /The data in Tessera is unchanged, and the backup is kept to try again \(tried 2 times/);
  assert.match(r, /Free space on the server's disk/);
  assert.match(r, /Technical detail migrating the staged database: database or disk is full \(13\)/);
  assert.match(retry, /<button type="button" class="button" id="rs-cancel">Cancel this restore<\/button>/);

  // The staged file was removed by hand: no promise of a retry, no Cancel.
  const stale = S.restoreStatusHTML({ ...RESTORE_STATES[1], pending: false }, { when });
  assert.match(text(stale), /^Last restore: not applied There was not enough disk space/);
  assert.match(text(stale), /nothing is waiting to be restored\. To try again, upload it again below\./);
  assert.doesNotMatch(text(stale), /kept to try again|tries again/);
  assert.doesNotMatch(stale, /rs-cancel/);

  // A result the start could not save says so.
  const unsaved = text(S.restoreStatusHTML({ status: { ...RESTORE_STATES[1].status, unsaved: true }, pending: true }, { when }));
  assert.match(unsaved, /could not save this result to disk, so it is shown only until Tessera restarts/);
  assert.doesNotMatch(r, /could not save/);

  const x = text(rejected);
  assert.match(x, /^Last restore: not applied The backup was made by a newer version of Tessera\./);
  assert.match(x, /the uploaded file was deleted\. Restore it with that version or a later one\./);
  assert.match(rejected, /staged &lt;db&gt; is newer/, "the detail is escaped");
  assert.doesNotMatch(rejected, /rs-cancel/);

  assert.match(text(canceled), /^Last restore: canceled The waiting restore was canceled/);
  assert.match(text(waiting), /^A restore is waiting/);
  assert.match(waiting, /rs-cancel/);

  // One heading the section can be focused on after the reload, and it leads.
  for (const h of [ok, retry, rejected, canceled, waiting]) {
    assert.match(h, /^<section class="set-group restore-status [a-z]+" id="restore-status" aria-labelledby="rst-status-h" tabindex="-1"><h3 id="rst-status-h">/);
  }
  assert.ok(S.backupHTML(RESTORE_STATES[1], { when }).startsWith(retry), "the result comes before Back up and Restore");
  assert.match(text(S.restoreConfirmHTML("b.db", 2048)), /the result is shown on this page when Tessera is back/);
});

test("the guided start scans nothing until a range is chosen", () => {
  assert.equal(S.welcomeSentence([], ""), "No networks chosen. Tessera will not scan.");
  assert.equal(S.welcomeSentence(["192.0.2.0/24"], ""), "Tessera will probe 254 addresses in 1 range every 15 minutes.");
  assert.match(S.welcomeSentence([], "198.18.0.0/20"), /4,094 addresses, far more than most/);
  const html = S.welcomeHTML([{ cidr: "192.0.2.0/24", interface: "eth0", addresses: 254 }]);
  assert.doesNotMatch(html, /checked/, "no network is ticked for the operator");
  assert.match(text(html), /Nothing is scanned until you choose/);
  assert.match(html, /href="#network">Skip for now/);
  assert.match(S.welcomeHTML([]), /found no network on this server's interfaces/);
  assert.match(S.SETUP_TOKEN_HINT, /setup-token/);
});

test("appearance choices are radios that say what they do", () => {
  const html = S.appearanceHTML({ appearance: "system", text_size: "large", density: "comfortable" });
  assert.match(html, /id="ap-appearance-system" name="ap-appearance" value="system" checked/);
  assert.match(html, /id="ap-text_size-large" name="ap-text_size" value="large" checked/);
  assert.match(text(html), /System Follows your device/);
  assert.equal(S.prefSaid("appearance", "dark"), "Theme set to dark.");
  assert.equal(S.prefSaid("density", "compact"), "Density set to compact.");
});

test("a secret from the environment says so and cannot be changed or cleared here", () => {
  const st = S.secretStates(
    { fingerbank_key_set: false, alert_url_set: true, unifi_api_key_set: true, proxmox_tokens_set: [true, false] },
    { fingerbank_key_set: true, alert_url_set: false, unifi_api_key_set: true, proxmox_tokens_set: [false, true] });
  assert.equal(st.fingerbank_key_set, "env");
  assert.equal(st.alert_url_set, "set");
  assert.equal(st.unifi_api_key_set, "both");
  assert.deepEqual([...st.proxmox_tokens_set], ["set", "env"]);
  const env = S.secretHTML("fingerbank_key", "API key", "env", true);
  assert.match(text(env), /Set in the environment/);
  assert.match(env, /data-state="env"/);
  assert.doesNotMatch(env, /<input|data-secret-act/);
  const both = S.secretHTML("unifi_api_key", "API key", "both", true);
  assert.match(both, /data-env="1"/);
  assert.match(text(both), /Clear it to go back to that one/);
  assert.match(S.SECRET_WORDS.clearEnv, /environment then applies/);
  assert.match(S.secretHTML("alert_url", "Webhook address", true, true), /data-state="set"/);
});

test("Your account offers to sign out everywhere else, and a password change says it did", () => {
  const html = S.accountHTML("vera", "viewer");
  assert.match(html, /id="so-go"[^>]*>Sign out everywhere else</);
  assert.match(S.PASSWORD_SAID, /other sessions of yours were signed out/);
  assert.match(S.OTHERS_SAID, /This session stays signed in/);
});

test("saved scan values that break a later rule are warnings, not errors", () => {
  assert.equal(S.savedWarningsHTML([]), "");
  const html = S.savedWarningsHTML(["198.18.0.0/15 is wider than a /16, the most Tessera sweeps, so it is skipped. Split it into /16 ranges or narrower."]);
  assert.match(text(html), /Saved settings to fix/);
  assert.match(text(html), /do not stop you saving other changes/);
  const chk = S.scanCheck("2001:db8::/64\n192.0.2.0/24", []);
  assert.deepEqual([...chk.v6], ["2001:db8::/64"]);
  assert.equal(chk.bad.length, 0);
  assert.match(S.scanWarnings(chk).join(" "), /2001:db8::\/64 is an IPv6 range. Tessera sweeps IPv4 only/);
});

test("every section reads as sentence case, with no arrows and no UK spellings", () => {
  const e = { active_probe_subnets: [], proxmox_instances: [] };
  const all = [
    S.appearanceHTML({}), S.accountHTML("ada", "admin"), S.scanningHTML(e, {}), S.sourcesHTML(e, {}, true),
    S.notificationsHTML(e, {}, true), S.usersHTML([{ id: 1, username: "ada", role: "admin", created_at: iso(1) }], "ada", [], { when }),
    S.tokensHTML([], { now: NOW }), S.backupHTML(), S.serverHTML(e),
    ...RESTORE_STATES.map((v) => S.restoreStatusHTML(v, { when })), S.iconsHTML([]), S.aboutHTML({ version: "2.0.0" }, { data_dir: "/srv/t", database: "/srv/t/t.db" }, true),
    S.welcomeHTML([]), S.restartBannerHTML(true),
  ].map(text).join(" ");
  assert.doesNotMatch(all, /→/);
  assert.doesNotMatch(all, /\b(colour|behaviour|licence|cancelled|analyse|catalogue|grey|centre|towards)\b/i);
  // No all-caps labels (acronyms and code aside).
  const words = all.match(/\b[A-Z]{5,}\b/g) || [];
  assert.deepEqual(words.filter((w) => !["NOTICE", "NTLM", "HTTPS", "UPNP", "SNMP", "ICMP", "DHCP", "ESPHOME"].includes(w)), []);
});

// ── two-step sign-in (2.1.0) ──

test("a typed code is told apart: six digits from the app, sixteen characters for recovery", () => {
  assert.equal(S.codeKind("123456"), "app");
  assert.equal(S.codeKind(" 123 456 "), "app");
  assert.equal(S.codeKind("12345"), "");
  assert.equal(S.codeKind("abcd-efgh-jkmn-pqrs"), "recovery");
  assert.equal(S.codeKind("ABCD EFGH JKMN PQRS"), "recovery");
  assert.equal(S.codeKind("abcd-efgh"), "");
  assert.equal(S.codeKind(""), "");
  assert.equal(S.groupKey("ABCDEFGHIJKLMNOP"), "ABCD EFGH IJKL MNOP");
});

test("each refused step says what to do next", () => {
  assert.match(S.stepSaid("bad_code"), /newest code/);
  assert.match(S.stepSaid("expired"), /password again/);
  assert.match(S.stepSaid("recovery_only"), /recovery codes/);
  assert.match(S.stepSaid("two_step_unreadable"), /administrator to reset/);
  assert.match(S.stepSaid("anything", 429), /Wait a minute/);
  assert.equal(S.stepSaid("unknown"), "");
});

test("enrollment shows the QR code, the key in fours, and a one-time-code field", () => {
  const html = S.enrollHTML({ secret: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", qr_svg: '<svg role="img" aria-label="QR code"></svg>' }, "en");
  assert.match(html, /<svg role="img"/);
  assert.match(html, /ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567/);
  assert.match(html, /id="en-code"[^>]*inputmode="numeric"[^>]*autocomplete="one-time-code"/);
  assert.match(html, /<label for="en-code">/);
  assert.match(text(html), /Microsoft Authenticator, Google Authenticator/);
  assert.match(html, /id="en-key-result" role="status"/);
});

test("recovery codes are listed once with a copy button, and the copy names the account", () => {
  const codes = ["aaaa-bbbb-cccc-dddd", "eeee-ffff-gggg-hhhh"];
  const html = S.recoveryCodesHTML(codes, "cc");
  assert.equal((html.match(/<li>/g) || []).length, 2);
  assert.match(html, /id="cc-copy"/);
  assert.match(S.recoveryCodesText(codes, "ada"), /^Tessera recovery codes for ada\. Each works once\.\naaaa-bbbb-cccc-dddd\neeee-ffff-gggg-hhhh\n$/);
});

test("Your account offers two-step sign-in by role and state", () => {
  const off = text(S.twoStepHTML({ enabled: false }, "operator"));
  assert.match(off, /^Two-step sign-in Off\./);
  assert.match(off, /Turn on two-step sign-in/);
  const adminOff = text(S.twoStepHTML({ enabled: false, required: true }, "admin"));
  assert.match(adminOff, /Required for administrators/);

  const on = S.twoStepHTML({ enabled: true, recovery_codes_left: 2 }, "operator");
  assert.match(text(on), /2 recovery codes left\. Make new ones soon\./);
  assert.match(on, /id="ts-off-form"/);
  // While it is on, a new app and turning it off ask for a code, not the
  // password.
  assert.match(on, /id="ts-new-code"[^>]*autocomplete="one-time-code"/);
  assert.match(on, /id="ts-off-code"[^>]*autocomplete="one-time-code"/);
  assert.doesNotMatch(on, /ts-new-pass|ts-off-pass/);
  assert.match(on, /id="ts-rc-code"[^>]*inputmode="numeric"[^>]*autocomplete="one-time-code"/);

  const admin = S.twoStepHTML({ enabled: true, required: true, recovery_codes_left: 10 }, "admin");
  assert.doesNotMatch(admin, /ts-off-form/);
  assert.match(text(admin), /cannot be turned off/);
  assert.match(text(S.twoStepHTML({ enabled: true, unreadable: true, recovery_codes_left: 0 }, "admin")), /cannot read your authenticator setup.*no recovery codes left/);

  // The section joins Your account only for a signed-in account.
  assert.match(S.accountHTML("ada", "admin", { enabled: true }), /id="ts-section"/);
  assert.doesNotMatch(S.accountHTML("ada", "admin", null), /ts-section/);
});

test("the Users list says who has two-step sign-in and offers a reset for others", () => {
  const users = [
    { id: 1, username: "ada", role: "admin", created_at: iso(48), two_step: true, two_step_state: "on" },
    { id: 2, username: "bea", role: "admin", created_at: iso(24), two_step: false, two_step_state: "off" },
    { id: 3, username: "otto", role: "operator", created_at: iso(5), two_step: true, two_step_state: "unreadable" },
    { id: 4, username: "vic", role: "viewer", created_at: iso(5), two_step: false, two_step_state: "off" },
  ];
  const html = S.usersHTML(users, "ada", [], { when });
  const t = text(html);
  assert.match(t, /Two-step sign-in on\./);
  assert.match(t, /not set up yet; required at the next sign-in/);
  assert.match(t, /this server cannot read it/);
  assert.match(t, /Two-step sign-in off\./);
  const resets = html.match(/<li class="ko set-user" id="user-(\d)"[\s\S]*?<\/li>/g).filter((li) => /data-user-act="two-step"/.test(li));
  assert.deepEqual(resets.map((li) => li.match(/id="user-(\d)"/)[1]), ["3"]);
});
