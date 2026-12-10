# Tessera 2.0 — Specification

What each milestone in [`plan-2.0.md`](plan-2.0.md) delivers, and how it is
verified. The interface milestones (U1–U8) are specified in
[`design-2.0.md`](design-2.0.md); this document covers their data and API needs.

Conventions used throughout: every new behavior has a test that fails without it;
"verify" lists are what Wes checks before merge; synthetic data uses the RFC 5737
address ranges and the RFC 7042 documentation MAC range.

---

## F1 — Independence and clean-room rules

- Replace the icon and palette inherited from other products (`tessera-icon.svg`,
  the palette comments in `style.css`). The new mark comes from U1.
- Extend `ARCHITECTURE.md` §10 with the clean-room rule: detections, identifiers
  and naming rules are written from public specifications and from Tessera's own
  measurements, recorded as fixtures. Nothing is ported from, quoted from or
  attributed to another product, including the maintainer's own.
- Add the same rule to `CONTRIBUTING.md`, where a contributor will read it.
- Extend the CI no-references check with any further product names the
  maintainer lists (kept out of this document on purpose).

*Verify:* CI no-references job passes; `git grep -i suite` finds only test and
cipher suites.

## F2 — Deferred 1.1.2 review items

- HTTP banners keep the `Server:` header, not the status line. Four banner rules
  (`microsoft/iis`, `openwrt`, `routeros`, `darwin`) cannot fire today.
- The fixture redactor: IPv6 in free text; Cisco-dotted and bare MACs; non-ASCII
  hostnames (Go's `\b` is ASCII-only); a domain kept when only the short name is
  known; leading-zero IPv4; hostnames equal to vocabulary words corrupting
  evidence; already-issued replacements being rewritten; `Description`.
- `TestEmittedClassesAreInTheVocabulary` misses `return "…"` in class functions.
- Three endpoints accept an empty body and write blank audit rows.
- `tessera migrate` prints the first-run banner; `export -h` exits non-zero.

*Verify:* each item's test fails on 1.1.2 and passes after.

---

## E1 — `tessera diff`

```
tessera diff -db <copy-of-a-database> [-json] [-against <older-tessera-binary>]
```

Replays the observation log in the given database with this build's reconciler
and compares the result with the entities stored in that database (or, with
`-against`, with another binary's replay of the same log). Reports, per host:
identity key, device class, OS, version, model, display name, confidence, and the
source and rules that decided each (from 1.1's provenance). Hosts that appear or
disappear are listed separately.

- Opens the database read-only. Never migrates it: an older database is copied to
  a temporary file and migrated there.
- Exit status 0 with no differences, 1 with differences, 2 on error, so it can
  gate a script.

*Verify:* a database diffed against the build that wrote it is empty; a planted
rule change reports exactly the hosts it touches; the input file's checksum is
unchanged afterwards.

## E2 — Exclusions

One model replaces the four partial mechanisms of 1.x.

| Field | Values |
|---|---|
| Target | IP, CIDR, MAC, or FQDN |
| Reach | `no-probe`, `no-alert`, `hidden` (`hidden` implies `no-probe` and `no-alert`; those two are independent) |
| Reason | free text, shown wherever the exclusion takes effect |
| Origin | `operator`, `controller` (E3), `suggested` (pending operator approval) |
| Expires | optional |

- **`no-probe`:** the active prober never sends a packet to a matching address.
  Checked at the point of send, not only at scope build, so an address that
  becomes excluded mid-sweep is skipped from then on. Passive and controller data
  still arrive.
- **`no-alert`:** discovered and shown, never alerts or enters review. The 1.x
  `Ignored` flag migrates to this.
- **`hidden`:** kept in the log, absent from lists and exports unless asked for.
- **FQDN targets** are resolved every prober cycle; every returned address is
  excluded for that cycle. A failed resolution keeps the previous cycle's
  addresses and logs a warning — it never silently stops excluding.
- Security-finding suppressions stay separate: accepting a risk on a device is a
  different decision from not looking at it.
- API: `GET/POST/DELETE /api/v1/exclusions`. Audited.

*Verify:* a prober test that excluded IP, CIDR, MAC and FQDN targets receive no
packets (counted at the socket); an FQDN whose resolution fails keeps excluding;
an upgraded 1.1.2 database's ignored hosts arrive as `no-alert` exclusions.

## E3 — Honeypots

**From the controller (primary).** UniFi lets an operator place a honeypot on a
network at a chosen address. The gateway treats any connection to it as a
security detection against the connecting client, and the address does not
appear in the controller's client list. Tessera reads the honeypot configuration
from the controller and creates a `controller`-origin `no-probe` exclusion for
each address before the first sweep, so it is never touched.

- Confirmed against the QA controller (Network application 11.1.65): `GET
  rest/setting`, section `ips`, fields `honeypot_enabled` and
  `honeypot[].ip_address`. Recorded with the measurement in
  `collector/unifi/types.go` and `ARCHITECTURE.md` §4.3. The prober's first
  sweep waits, bounded, for the first honeypot sync; an unreachable controller
  keeps the stored exclusions.
- A honeypot is shown as a device of class `decoy`, a new vocabulary class. It
  meets the vocabulary's bar: the operator's response is different from any
  other class (leave it alone, and treat any device that talks to it as
  suspect).

**By observation (secondary).** For decoys no controller reports, a heuristic
proposes a `suggested` exclusion; it is never applied unattended unless
`auto_exclude_suspected_decoys: true`. The heuristic is defined *after* Tessera
captures the QA network's honeypot as a fixture in this milestone — from what
that capture shows, not from any prior rule. It never overrides a controller,
vendor or operator identity.

**Ports are evidence, not identity.** Audit every rule: any rule that reaches a
confident verdict from an open port alone, with no confirming banner, title or
certificate, is capped below the band the reconciler acts on. The audit is a
test over the rule table, so a new port-only rule fails CI.

*Verify:* with a controller-declared honeypot, zero packets reach it across a
full sweep; the captured decoy fixture yields a suggestion and a real device with
the same open ports does not; the rule-table audit test fails on a planted
port-only rule.

## E4 — Identity without a MAC

When no MAC is available, Tessera keys a host on an identifier the device
publishes itself, tried in this order:

| Identifier | Confidence | Source |
|---|---|---|
| ~~MAC address in a DNS-SD TXT record~~ (dropped, see below) | — | — |
| UPnP device UDN | high | SSDP (the USN of a unicast search) |
| Vendor device id in DNS-SD (where the vendor documents it): the HomeKit Device ID in `_hap._tcp` | high | mDNS, already queried |
| SSH host key fingerprint (RFC 4253 key exchange, no authentication) | medium | new probe |
| Self-signed TLS leaf certificate fingerprint | medium | new probe |

*Amended during E4:* the MAC-in-TXT row was dropped. No public specification
defines a TXT key that carries the interface MAC, and the MAC-shaped TXT
values measured on the QA network matched no MAC Tessera had seen for any
device. The vendor-id row is filled by the HomeKit Device ID, which its
vendor documents. ARCHITECTURE §3.5 has the detail.

- **A value seen on two devices identifies nothing.** A cloned SSH host key or a
  reused certificate is marked shared, links no hosts, and any link it already
  made is undone. Without this, one VM template merges every VM built from it.
- A host that later gains a MAC is re-keyed to it, and annotations and merges
  follow.
- The SSH probe sends no credentials and closes after the server's host key. The
  TLS probe records only the leaf it is handed.

*Verify:* E1 diff of the QA database reviewed host by host; fixtures for a
re-addressed device keeping its identity, a cloned host key linking nothing, and
a late-arriving MAC re-keying a host; probe output checked against
`ssh-keygen -lf` and `openssl x509 -fingerprint` on live QA hosts.

## E5 — Naming quality

- A product name is preferred to the name of a component inside it. When the only
  fact is a component maker (a Wi-Fi or cellular module), the hardware line is
  left empty rather than naming the component as the device.
- Legal suffixes (`Inc.`, `GmbH`, `Co., Ltd.` and similar) are stripped wherever a
  vendor name is displayed.
- **Specificity guard:** a model value that is a less specific form of the current
  one (the same string with characters dropped) never replaces it, whatever the
  sources' ranks.
- New lookup tables are built from public sources, each recorded in `NOTICE.md`
  with its license before it is merged.

*Verify:* a fixture per rule; the E1 diff shows only display fields moving.

## E6 — Rule coverage and collector health

- `GET /api/v1/coverage`: for every rule and identity probe, how often it has
  fired on this network and when last. A probe that has never fired is listed as
  such.
- What the install cannot see: unprivileged container, packet capture off, ICMP
  unavailable, scopes skipped, controller unreachable.
- **Collapse warning:** a collector whose result count falls below a set fraction
  of its own recent median raises a health warning. A controller that returns 3
  clients instead of 50 must not read as 47 devices leaving.

*Verify:* the F2 banner rules show as fired on a network with a matching host; a
collector stub returning a tenth of its median raises the warning and no
`device_offline` events.

## E7 — Correction feedback loop

Gated (plan §7): built if the QA instance has about five real manual
corrections when E6 merges. If built:

- When a manual value wins, the inference result it displaced is kept.
- A list of hosts where Tessera disagrees with the operator; rules ranked by how
  often they are overridden.
- "Report this" produces a redacted fixture and issue text to copy or download.
  Nothing is sent anywhere.

*Verify:* an override records the displaced verdict; a report round-trips
through `tessera fixture` replay and passes the F2 redactor leak test.

---

## Interface data needs

The interface milestones need these from the API; each is additive under
`/api/v1`.

| Need | Endpoint |
|---|---|
| Per-subnet address map, one entry per address with state, family and flags | `GET /api/v1/subnet/{cidr}/map` |
| Per-claim evidence for a host: value, sources, confidence, rules | `GET /api/v1/host?id=…` gains `claims[]` |
| Changes since a point in time, grouped | `GET /api/v1/events/summary?since=…` |
| Exclusions | `/api/v1/exclusions` (E2) |
| Coverage and health | `/api/v1/coverage` (E6) |
| Per-user interface preferences: appearance (`light`, `dark`, `system`, default `system`), text size, density | `GET /api/v1/me` gains `preferences`; `PUT /api/v1/me/preferences` |

## R1 — Release

- Defaults in `plan-2.0.md` §5.
- `NOTICE.md`: no `UNVERIFIED` entries.
- Upgrade from 1.1.2: migrations run on a copy of the QA database first; the E1
  diff of that upgrade is read before release.
- Version pinned in the five places it lives; tag `v2.0.0` on the commit built.
