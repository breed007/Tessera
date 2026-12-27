# Tessera — architecture

How Tessera is built and, more usefully, **why it is built that way**. Several
decisions here look arbitrary until you know what they are defending against.

This document is the referent for the `§` markers throughout the source. A
comment reading `// §4.2: read-only, no raw sockets` points at
[§4.2](#42-the-active-prober) below. The numbering is load-bearing — if you
renumber a section, fix the references with it.

A handful of comments still carry `§M7`–`§M12` markers. Those referenced
development milestones from the pre-1.0 build-out, not sections of this
document; treat them as historical. They are being retired as the files around
them are touched — please do not add new ones.

---

## 1. What Tessera is

A **discovery-first IPAM** for homelab and small-business networks, written in Go.

Traditional IPAM is a database a human seeds and curates. Tessera *discovers*
what is on the network and reconciles conflicting evidence into an inventory that
a human then annotates and corrects. The inventory is a **continuously
reconciled view of what is actually on the wire**, not a record of what someone
once typed.

Single static binary, SQLite, no cgo in the default build. Vanilla-JS UI with no
build step, embedded via `go:embed`.

---

## 2. The one rule

```
collectors → append-only observation log → reconciliation → entity layer → API/UI
```

**Nothing writes entities directly.** Every fact enters as an observation, and
the reconciler rebuilds the entity layer from that log.

Three properties fall out of this, and they are the reason the rule is absolute:

- The inventory is **reconstructable** by replaying the log from empty.
- Every classification is **auditable** back to the evidence that produced it.
- A collector cannot corrupt the inventory, only add evidence to it.

The rule is enforced structurally, not by convention: collectors are handed an
`observation.Sink` and have no access to the entity tables at all. That makes
"one rule" a compile-time fact rather than a review checklist.

If you are adding a collector and find yourself wanting to write an entity
directly, the answer is always to emit an observation instead.

---

## 3. The data model

### 3.1 The observation log

One immutable assertion, in one shape, from every source:

| Field | Meaning |
|---|---|
| `source` | which kind of signal produced it (`passive_arp`, `active_ntlm`, `unifi`, `manual`, …) |
| `subject_type` / `subject` | what it is about — a MAC, an IP, or a host key |
| `attribute` | what is being asserted (`hostname`, `os_guess`, `open_port`, …) |
| `value` | the asserted value |
| `confidence` | 0–100, this source's confidence in **this specific assertion** |
| `observed_at` | when the signal was seen, not when it was written |

Append-only. Observations are never updated in place; a changed fact is a new
observation, and disagreement is preserved rather than overwritten. Rows leave
the log in three ways only: compaction removes repeated sightings (§9),
forgetting a device removes its rows, and an operator who clears a claim in
the device ledger (`clear` on the annotate call) removes their own `manual`
rows for it from every subject the reconciler folds into that device, so the
sources' answer shows again. An operator's forget or clear writes an audit row
with the number of rows removed; a clear's row names the claims, not the
values.

### 3.2 The entity layer

The reconciled "current best view": hosts, interfaces, addresses, subnets,
services, topology. Entirely derived — **rebuildable from the log at any time**,
never a source of truth.

One exception: **human annotations are authoritative.** When an operator names a
device, marks it expected, or corrects a classification, that annotation enters
the log as a `manual` observation and wins reconciliation regardless of what any
collector says. Discovery informs; the human decides.

A useful consequence: because entities are rebuilt rather than migrated, changing
how a value is derived retroactively fixes every stored record on the next
reconcile.

### 3.3 Reconciliation

The engine folds the log into entities. For each contested attribute it picks a
winner by **effective confidence** — the source's confidence decayed by the age
of the observation — with source tier only as a tiebreak, and manual annotations
always authoritative.

**Disagreement is surfaced, not hidden.** When two sources assert different
values with meaningful confidence, the higher one becomes current *and* a
conflict is recorded, visible in the UI with both sides and their provenance. An
inventory that quietly picks a winner teaches you to trust it more than it
deserves.

Operators can also set a **source precedence** rule ("prefer UniFi for
`device_class`"), which overrides the confidence contest for that attribute
without touching any collector's numbers.

### 3.4 Reviewing a change: `tessera diff`

Because entities are derived, a change to the reconciler changes every stored
classification on the next rebuild, silently. `tessera diff -db <copy>` makes
that visible before it ships: it replays the copy's log with this build and
compares the result, host by host, with the entities stored in the copy, or
with another build's replay of the same log (`-against <binary>`). Identity
key, device class, OS, OS version, model, vendor, display name and confidence
are compared, with the source and rules that decided the class and the OS, and
so is the set of MACs each host owns.

- **The input is never written.** It is opened read-only and copied into a
  private temporary directory; only the copy is migrated and read, and SQLite
  never opens the original. A `-wal` beside the input is copied with it, and
  if either file changes while it is read the copy is taken again, so a
  checkpoint between the two reads cannot produce a torn copy. The copy is
  removed on exit, including on an interrupt.
- **A database from a newer build is refused** (exit 2). An older build cannot
  read what later migrations mean, and "no differences" from it would be false.
  A file with no recorded migrations or no observation log is not a Tessera
  database and is refused too.
- **The reconcile thresholds come from the instance's config.** The half-life
  decides which value wins a contest, not only the confidence shown, so a
  replay on other thresholds reports changes no rule made. `-config auto` (the
  default) reads `/etc/tessera/config.yaml` when it exists and uses the built-in
  defaults when it does not; a file that exists but cannot be read is an error.
  `-config none` forces the defaults. The report names the thresholds and
  where they came from.
- **The clock is pinned** to the newest observation in the log. Confidence
  decays with age, so a replay against the wall clock would change minute to
  minute. The daemon rebuilds every 30 seconds, so on a live log its stored
  entities were written at almost the same instant.
- **Hosts are matched by key.** A host that vanished under one key and appeared
  under another is reported as re-keyed when they share a MAC and the match is
  one-to-one. An address alone links them only when one side has no MAC: two
  devices with different MACs that held the same lease are two devices.
- **Identity re-keys are grouped (2.0 E4).** Several MAC-less hosts whose
  addresses all went to one new host are reported as *joined* (a device that
  moved, now keyed on its own identifier); one host whose addresses went to
  several MAC-less hosts as *split* (an identifier that turned out to be
  shared). A re-key or join onto an identifier key names the kind of
  identifier, and the report lists the identifiers this build found shared.
  Report schema 2; the replay schema `-against` reads is unchanged.
- **`-against`** runs `<binary> diff -replay -db <input> -config <same>`, which
  prints that build's replay as JSON, including the observation count and the
  thresholds it used. Both must match this build's, or the comparison is
  refused. Builds before 2.0 have no such output, so the other binary must
  itself have `tessera diff`. The child has a deadline (`-against-timeout`,
  default 10 minutes) and an output cap, and is interrupted (then killed)
  rather than orphaned. The `-replay` flags and JSON are a contract between
  builds: change them only by bumping the schema version.
- **Fields the baseline cannot know** (a database written before OS version or
  provenance were stored) are listed as not compared instead of reported as
  changed on every host.
- **The vendor (2.0 E5)** is the one the API shows for the host: its first
  interface, in MAC order, that has one. A replay lists the optional fields it
  carries (`fields`); an `-against` build whose replay does not list `vendor`
  (anything before E5) has its vendor listed as not compared. Report schema 3.

The reconciler's `Replay` is the same fold as `Rebuild` without the write, and
is deterministic: the same log, merges, precedence and clock give the same
snapshot.

### 3.5 Identity without a MAC

A MAC is the primary identity, and an address with a current owner MAC folds
into that MAC's host.

**Facts follow their holder (2.0 B2).** A fact recorded against an address (a
name, an OS, open ports, an operator's note) belongs to whichever device held
the address when it was recorded, and the reconciler leaves it off every
other. For the device keyed to an address now, these times belong to someone
else:

- each run of another MAC's bindings to the address, from ten minutes before
  its first binding to ten minutes after its last (one pass records a name
  seconds before or after the binding that goes with it). A binding made
  within ten minutes of one by the owner, when the owner binds again before
  the other MAC's last binding, is not another holder's: two MACs that answer
  for the address together (a MAC-translating extender, a shared VRRP or
  CARP address) are co-holders, and what is recorded then stays with the
  device the address is keyed to. A newcomer that takes the address minutes
  after the owner's last binding, and has gone before the owner returns, is
  a successive holder, not a co-holder;
- each episode of an identifier seen there that is not the current device's
  (for a MAC owner: any identifier not anchored to that MAC), widened the
  same way;
- if another device held the address first, everything before the owner's
  first binding less ten minutes, or before the binding itself when the other
  device was seen inside those ten minutes.

So the next device at an address never inherits the last one's facts, and a
device that returns to its old lease does not take what was recorded while
another device held it, but keeps what was recorded during its own earlier
tenure. An address no other device held keeps everything: a device first seen
by address keeps its history when it gains a MAC. The spans are stored with
the address (not served). A host's evidence in the device ledger leaves out
the same rows, and so does the raw log (`/observations`) whenever a device is
hidden from the reader. A fact recorded in a gap, after one holder's last binding
plus ten minutes and before the next one's first less ten, cannot be told
apart and counts for the device keyed to the address now.

An address with no owner (anything behind a router that
no controller reports) used to become a provisional `ip:` host, and a new device
whenever it moved. Since 2.0 (E4) it is keyed on an identifier the device
publishes itself, carried in the log as a `device_id` observation whose value is
the key, strongest first:

| Key | Identifier | Tier |
|---|---|---|
| `udn:` | UPnP device UDN (UPnP Device Architecture 1.1), from a unicast SSDP search | high |
| `hap:` | HomeKit Device ID, the `id` key of a `_hap._tcp` TXT record | high |
| `sshfp:` | SHA-256 of the SSH host key (RFC 4253/4251), as `ssh-keygen -l` prints it | medium |
| `tlsfp:` | SHA-256 of a self-signed TLS leaf (X.509) | medium |

`ip:` remains the fallback, below all four. A MAC published in a DNS-SD TXT
record is not used: no specification defines a TXT key that carries the
interface MAC, and the MAC-shaped values measured on the QA network (2026-12-10)
matched no MAC Tessera had seen for any device.

The rules (`internal/reconcile/identity.go`) run between the ownership pass and
the fold, from the log alone:

- **Shared.** An identifier seen on two addresses at once (episodes that overlap
  within ten minutes), or while two different MACs held its addresses,
  identifies nothing and keys no host. A move is sequential, old address then
  new, so it keeps its identity; a cloned VM answers on both addresses in the
  same sweep. Shared is permanent, and a link the identifier made earlier is
  undone on the next rebuild. Log compaction deletes the repeated sightings
  that showed the overlap, so each rebuild that finds an identifier shared
  records a `device_id_shared` mark for it in the log (source `reconcile`),
  and the app rebuilds once more right before every compaction. The mark is
  what keeps the identifier shared once its evidence is gone.
- **Known limits of "at once".** Clones that are never online at the same
  time cannot be told apart from one device that moved, and are linked until
  the first sweep that finds both; that is accepted. With a probe cycle of ten
  minutes or less, a device's last sighting on its old address and its first
  on the new one fall within the window, so a device that moves reads as
  shared. That fails safe (no link, never a wrong one), but it means
  identifiers do not follow moves at that cadence; the default cycle is 15
  minutes.
- **Honeypots.** A current controller-declared honeypot (2.0 E3) keeps its own
  `ip:` host. Its identifier sightings are dropped before any rule runs: a
  honeypot can present the gateway's host key, which is anchored to the
  gateway's MAC and would otherwise pull the decoy onto the gateway.
- **Same device.** Identifiers seen together on one address are one device, so
  a pass that misses one probe does not re-key the host. A medium identifier
  never joins two groups that each hold a different high one.
- **Anchor.** A group whose identifier was seen on an address while a MAC held
  it is that MAC's device: its MAC-less addresses fold into the MAC host. That
  is how a host that later gains a MAC is re-keyed to it. A MAC that took an
  address only after the identifier stopped answering there anchors nothing.
- **Key.** A MAC-less address takes the group of the strongest identifier in
  its latest pass, keyed on the group's anchor MAC or else its strongest
  identifier. The claim ends when another device answers on the address:
  something answered a probe there after the identifier was last seen on it,
  and the identifier has since been seen on another address; or another
  identifier was seen there in a later pass; or a confident source now names
  the address with a name no source gave it during the claim; or the address
  has answered for a week without presenting the identifier. Names are
  compared by their first label, so `nas`, `nas.lan` and an FQDN are one
  name. A trailing `-N` is ignored only when the name without it was seen
  during the claim, so `printer` and its mDNS conflict rename `printer-2` are
  one name, while `node-1` and `node-2` are siblings and two. A real change of name (a DHCP client that renames itself) still
  ends the claim, because nothing in the log tells it from a new device that
  publishes no identifier. The address then becomes
  whatever now answers on it, an `ip:` host if that device publishes nothing.
  Time alone ends no claim: a device that keeps answering but stops presenting
  its identifier for longer than `stale_after` is still the same host. A
  device that moves keeps its old address as history until something else
  answers there, as a MAC host does.

**Annotations and merges follow the key.** An annotation on an
identifier-keyed host is recorded against the key (subject type `host`), and
the reconciler resolves it, like any key a merge names, through the same
grouping. When the key changes, because the host gained a stronger identifier
or a MAC, they land on the new key. An `ip:` key named by an older merge
follows its address's identity, and follows it onto a MAC only when the
device's own identifier proves the MAC is the same device. When an identifier
turns out to be shared, an annotation made on it stays on every host the link
splits into, where an operator can see and correct it; a merge that named it
stops applying until the operator merges again.

---

## 4. Collectors

Every collector writes through the same sink. They differ only in what they can
see and how much they are allowed to disturb the network.

### 4.1 The passive sensor

Reads a SPAN/mirror or tap interface and parses ARP/NDP, DHCPv4/v6, mDNS, SSDP
and NetBIOS. It transmits nothing.

The mirror destination is RX-only and frequently has no usable address, so
**probes must never egress a capture NIC** — the active prober binds its source
address to the management interface explicitly for this reason.

Packet capture requires libpcap and cgo, so it lives behind a `pcap` build tag.
**The released binaries are pure Go, so passive capture is off in shipped
builds.** That is a deliberate trade — a single static binary with no runtime
dependency — but it means DHCP fingerprints and passive mDNS, two of the
strongest signals, are unavailable to most installs unless the operator builds
with `-tags pcap` and wires a mirror port.

### 4.2 The active prober

A scoped, rate-limited prober: ICMP, TCP connect, UDP service probes, banner
grabs, reverse DNS, SNMP, unicast mDNS, the identification probes in §8, and
the device identifier probes in §3.5 (an SSH key exchange on 22 that stops
before authentication, a TLS handshake on TLS ports already found open, one
unicast SSDP search).

Four rules govern it, and all four are defensive:

- **Never unscoped.** Subnets are mandatory and explicit. Configuration
  validation refuses to start an enabled prober with an empty scope.
  Within the scope, `no-probe` exclusions (§4.4) are checked before every send.
- **Connect scans only.** No SYN scanning and no hand-built TCP or ARP
  packets. The one raw socket is for ICMP echo, opened only when the kernel
  refuses an unprivileged datagram ICMP socket, and only with `CAP_NET_RAW`.
  Tessera is not a port scanner or a vulnerability scanner (§8), and it should
  never look like one to an IDS.
- **Absence is never a fact.** A timeout or non-response records *nothing*. It
  never records "device is not X" or "port is closed". Only positive
  observations enter the log.
- **Gentle by default.** Rate-limited, bounded concurrency, and a long cycle
  interval.

One consequence of the last two worth internalizing: a probe that finds nothing
is indistinguishable in the log from a probe that never ran. That is correct, and
it is why probe wiring must be verified by looking at real output rather than at
a passing test.

### 4.3 Controller and hypervisor pollers

Read-only integrations that supply facts the wire cannot: UniFi (clients, device
models, switch-port topology, configured networks), Proxmox VE (VM and container
inventory), DNS and DHCP servers (names and leases).

These are the most authoritative source for some attributes and a poor one for
others. A controller's user-assigned alias is close to ground truth; its own
device *fingerprint* is a guess, and demonstrably beatable by reading the device
directly.

Credentials come from the environment or the encrypted settings store. Local
authentication methods only.

**UniFi names and port counts (2.0 R1).** Tessera bundles no Ubiquiti data;
the three lookup tables 1.x shipped had no terms allowing redistribution and
were removed. The poller names gear by the controller's `model_display`, then
the opted-in device list, then `shortname`, then the `model` code, and takes a
switch's port count from the length of its `port_table` (measured on the QA
controller: it always equals the highest `port_idx`). A client's model is the
controller's `device_name`, its own fingerprint result; a bare `dev_id` names
nothing without Ubiquiti's fingerprint database, which Tessera does not have.
The device list (`internal/devicelist`, `unifi.device_list`, off by default) is
Ubiquiti's public product list, downloaded on the operator's opt-in to the data
directory at most weekly, size-capped, validated and kept as the last good
copy; turning it off deletes it. Downloads follow redirects only on the same
scheme and host, and dial public addresses only. Its format is unpublished, so
the parser reads only `devices[]` fields `unifi.network.model` (the
controller's code, matched first), `sku`, `shortnames`, `sysid`/`sysids`,
`product.name`/`abbrev` and `unifi.network.numberOfPorts`, all optional, and
rejects a document with no product it could match. Many products carry no port
count, so the controller's port table remains the main source of one.

**Honeypots (2.0 E3).** A UniFi gateway can place a honeypot at an
operator-chosen address, and it logs any connection to that address as a
security detection against the connecting client. The address is not in the
client list. The poller reads it on every poll, first, before anything else it
writes. Measured on Network application 11.1.65 (UniFi OS 6.1.7): `GET
<prefix>/api/s/<site>/rest/setting`, the section whose `key` is `ips`, fields
`honeypot_enabled` and `honeypot[]` (`ip_address`, `network_id`, `version`).
A later Network application update on the same controller moved it to the
section whose `key` is `device_guard`, fields `enabled` and `decoys[]` (the same
three fields plus `state`). The poller reads both shapes, and the union when a
response carries both. Each address becomes a `controller`-origin `no-probe` exclusion, kept in step
with the controller (added when declared, removed when no longer declared),
and an enabled honeypot is shown as a host of class `decoy`. A disabled one is
still excluded: nothing answers there, so excluding it costs nothing.

The order at startup is what makes this hold. The prober's first sweep, and any
rescan, waits for the poller's first honeypot step, bounded at 90 seconds. A
controller that cannot be read, or that declares no honeypot list in either
shape, never triggers a sync, so the exclusions stored from earlier polls keep applying
through an outage or a restart. Exclusions never lapse because the controller
went quiet.

### 4.4 Exclusions

One model covers everything Tessera is told to leave alone (2.0 E2). An
exclusion has a **target** (IP, CIDR, MAC or FQDN), a **reach**, a free-text
**reason** shown wherever it takes effect, an **origin** and an optional
**expiry**. It is operator workflow state in its own table, outside the log: it
changes what Tessera does and shows, never what it has recorded.

A MAC target may be written with colons or hyphens (six groups), as 12 bare
hex digits, or in the dotted form `0000.5e00.5301`. The dotted form is also
the shape of a host name, so it is read as a MAC only when all three groups
are hex and the last one contains a digit: no top-level domain does, so
`dead.beef.cafe` and `cafe.babe.home` are host names. A MAC whose last four
digits are all letters is written with colons. Eight colon groups of two hex
digits are refused as an 8-byte hardware address rather than read as IPv6;
other colon forms are IPv6. Eight groups of one hex digit each, such as
`1:2:3:4:5:6:7:8`, are one of those other forms: no hardware address is
written that way, so the target is the IPv6 address `1:2:3:4:5:6:7:8`
(`0001:0002:…:0008` in full) and is accepted.

| Reach | Effect |
|---|---|
| `no-probe` | The prober never sends the target a packet |
| `no-alert` | Listed, but never alerts or enters review |
| `hidden` | Both, and absent from lists and exports unless `include_hidden` is set |

In the address map behind the mosaic (`GET /api/v1/subnet/{cidr}/map`), an
address held by a hidden device keeps its state, so it is never offered as
free, and carries only the `hidden`, `no-probe` and `no-alert` flags: no name,
MAC, class or conflict. `include_hidden` works there as it does on every other
read.

Hidden is access control for viewers. `include_hidden` is honored only for an
operator or admin; a viewer gets nothing about a hidden device on any read,
not even that its address is in use. The map shows the address as free and
the counts follow; host detail returns 404; events, observations, conflict
resolutions and the availability trend leave its subjects out; and the hidden
exclusion is not in a viewer's exclusion list. The reads built from the entity
layer go through `entitiesFor` or `entities`, and the ones read straight from
the store filter on `Registry.HiddenSubjects`. The next device at a hidden
device's address does not inherit what was recorded against the address while
the hidden device held it (§3.5).

`no-probe` and `no-alert` are independent; `hidden` implies both. The 1.x
`Ignored` flag was migrated to `no-alert` (migration 0021) because that is
exactly what it did. Making `no-alert` imply `no-probe` would have quietly
stopped probing every device an operator had ever ignored.

**`no-probe` is checked at the point of send.** Every technique in the prober
reaches the network through one seam (`sender` in `collector/active`), which asks
the exclusion registry before each dial, datagram, echo request and PTR lookup.
An exclusion added mid-sweep therefore stops the next send, not the next sweep,
and the on-demand rescan, which ignores scope, still honors it. A test parses
the collector packages and fails if anything outside the seam opens a socket,
writes to one, builds an HTTP client, resolves a name, runs a command or calls a
raw socket package. Reverse DNS goes to the resolver rather than the
host, but an excluded address gets no lookup either: "no active work on this
address" is a rule an operator can check, and a list of which techniques count
is not.

**Targets that move are re-resolved.** A MAC target excludes every address the
entity layer (in any state, freed included) and the kernel ARP table bind to
it. When the device is seen nowhere, its last-known addresses stay excluded;
they are stored, so a restart keeps them. An FQDN is resolved at the start of
each sweep; a failed or empty answer keeps the previous addresses and logs a
warning, and the last good answer is stored so a restart with DNS down still
excludes it. Neither ever falls back to excluding nothing: over-excluding is the
safe direction. Another device that turns up on one of those last-known
addresses is not probed either, so its host carries a mark for the MAC
exclusion with `via: last-known-address`, reach `no-probe` only and a reason
naming the address and the MAC: the device may be someone else's, so it is
neither hidden nor kept out of review. The on-demand rescan also refuses any
device an exclusion with `no-probe` covers, whatever its current addresses,
and its 409 names the exclusion (`exclusion_id`, `exclusion_target`).

**Exclusions govern discovery probes, not integrations.** Endpoints the
operator configured by name (the UniFi controller, Proxmox hypervisors, the DNS
server, Fingerbank, alert webhooks) are contacted even if an exclusion covers
their address: configuring one is an explicit instruction to talk to it. The
seam test scans every collector package and exempts only those clients, by
package, with the reason written next to the list.

**Origins.** `operator` exclusions come from the API and UI. `controller`
exclusions (a declared honeypot, §4.3) cannot be deleted through the API, since
the controller would re-declare them. `suggested` exclusions take no effect until
an operator approves them. Expiry is checked at the moment of use, so an expired
exclusion stops applying without a reload.

**Suspected decoys** (`internal/decoy`). For a decoy no controller reports, a
heuristic proposes a `suggested` `no-probe` exclusion after each reconcile. It
comes from one capture of a gateway honeypot by Tessera's own prober (fixture
`decoy-gateway-honeypot`): TCP 22, 80 and 445 accepted a connection and never
sent a byte, and every other port was silently dropped. The rule: at the latest
sighting of each port, within the last week, port 22 sent zero bytes (an SSH
server speaks first, RFC 4253 §4.2) and an HTTP port sent zero bytes in answer
to Tessera's HEAD, with at least three TCP ports open and no banner on any.

Silence must be proven, not inferred from a missing banner. The prober records
a `silent_service` observation only when its banner grab ran (banners on) on 22
or an HTTP port and read nothing; an HTTP answer without a `Server` header is
not silent. With banners off nothing is recorded and nothing is suspected, and
an SSH tarpit beside client-first services (TLS, SMB, RDP) does not qualify. A
host with a vendor MAC is skipped as already identified, so in practice the
rule works off the local segment, where Tessera sees no MAC.

The heuristic never fires on a host a controller, vendor fingerprint or
operator has described. Deleting a pending suggestion declines it for good; a
pending suggestion whose host stops qualifying (a banner appears, or the
evidence ages out) is withdrawn. Nothing applies by itself unless
`active_probe.auto_exclude_suspected_decoys` is set. An automatic exclusion
never expires and is never cleared by probing the address, which would send a
real decoy the probes the exclusion exists to stop. It is lifted only on
evidence that needs no probe, newer than the exclusion: a DHCP lease on the
address, or a binding of a MAC to it from the controller's client list, the
DHCP lease table or passive DHCP (`decoy.LiftEvidence`). A decoy asks for no
lease and a controller does not list its own honeypot as a client. Automatic
exclusions written by an E3 build with a 14-day expiry are rewritten without
one.

**A current honeypot has no owner MAC.** The gateway hosting it answers ARP for
its address, so an ARP binding to it is real, but the reconciler never lets one
pull the address (or the `decoy` class) onto the gateway: the honeypot stays its
own ip-keyed host. "Current" means the log has the controller's decoy
declaration for the address AND its `controller` exclusion is in effect at the
reconcile's clock. The guard follows the same record the prober obeys: it holds
through a controller outage (the exclusion persists), lifts when the
controller drops or moves the honeypot (the sync removes the exclusion), and
reads only the database, so a `tessera diff` replay is deterministic. Once
lifted, a device that takes over the address owns it normally, and the old
declaration's class and model are not folded into that device.

Security-finding suppressions stay separate: accepting a risk on a device is a
different decision from not looking at it.

### 4.5 Coverage and collector health

`GET /api/v1/coverage` (2.0 E6) says what Tessera has been able to see on this
network and what it cannot see.

**Rule coverage is derived, not counted.** Each rebuild runs inference on every
host except a decoy, classified or not, and notes every rule that cast a vote
(`internal/reconcile/rules.go`). The answer is still applied only where an
authoritative source left a gap, so classifications do not change. The
identity pass notes every device identifier it reads. Because a rebuild
replays the whole log, the counts it produces are a property of the log: the
same after a restart, after compaction (which keeps the first and latest row of
every fact) and in a `tessera diff` replay. A live counter bumped per rebuild
would grow every 30 seconds and mean nothing. What the log cannot keep is a
rule that fired on a device since forgotten, so the time each rule last fired
is stored (`rule_coverage`) and never moves backward; a rule's "last fired" is
the latest sighting of a host it fired on, not the wall-clock time of a
rebuild, so it does not tick forward on a stale host. Only `Rebuild` writes
the table; `Replay` writes nothing. The catalog in `rules.go` lists every rule
`inference.go` can vote with, checked by a test, so a rule that never fires is
listed as such rather than missing.

**What the install cannot see** is assembled when asked, from the running
process: an unprivileged container (`/proc/self/uid_map` maps its root to a
host user), a build with no packet capture or capture turned off, ICMP off or
unavailable and which socket it uses, subnets the sweep skips, controllers and
sources whose last cycle failed, collapsed collectors, and scopes excluded from
probing. Each entry carries a sentence the interface shows as written.

**Collector health** (`internal/health`). Each polling collector (UniFi,
Proxmox, DHCP leases, DNS, the active sweep) reports every cycle: how many
devices it returned, or that it could not read them. Both kinds are stored
(`collector_samples`, a failed cycle as count -1), and the state is replayed
from them at startup, so a collapse or an outage survives a restart.

- **Baseline:** the median of the collector's healthy samples in
  `health.collapse_window` (48 hours). The warning arms once
  `collapse_min_cycles` (6) samples exist and the baseline is at least four
  devices.
- **Collapse:** a sample below `collapse_fraction` (0.5) of the baseline. The
  baseline is frozen at its value before the collapse, and samples taken
  during it never enter it. How long the warning lasts therefore depends on
  time alone, not on how much history exists. Were low samples let into the
  median, the warning would clear after half the window, about when the
  missing devices go stale, and the hold would never hold anything.
- **Recovery:** a sample at or above the threshold of the frozen baseline.
- **Acceptance:** a collapse that has lasted the whole window is the network's
  real size; its samples become the new baseline. Config validation requires
  the window to be at least 6 hours longer than `reconcile.stale_after`, so
  every device the collector stopped reporting is stale, and held, by then.
- **Unreachable:** a cycle that could not read its devices. It lasts until the
  next successful cycle and is never accepted, because an unreadable
  controller says nothing about the network. A collector removed from the
  configuration stops counting, whatever its stored history says.
- **Partial read:** a cycle that read some parts and not others (one Proxmox
  node or guest, one DNS source). The collector remembers which subjects each
  part returned on its last good read (`collector.Parts`) and names those of
  the failed parts; only they are held. The sample counts the unread parts at
  their last size, so a part that cannot be read does not look like a
  collapse. The tracker stores the held names, each with when it was first
  unread, so a restart does not release them early. The collector's own
  record of its parts is in memory only: until a restarted collector has read
  every part once, a partial read is reported as a failed cycle. A device read
  this cycle under another part (a guest migrated off a node that is down) is
  counted where it was read, not again from the part that could not be.
- **Re-arming after acceptance:** if the count returns to the threshold of the
  baseline from before the accepted collapse, the acceptance was wrong. The
  accepted samples are dropped and the baseline is learned again from the
  return, so a second collapse warns and holds like the first.
- **Flapping:** each change of state is a row in the change history. A
  collector that changes state four times in two hours is recorded once as
  flapping, and its changes are not recorded again until it has gone an hour
  without one; then one more row says it is steady and in which state. A
  source failing every other poll otherwise wrote a row per poll. Only the
  history is coalesced: the holds above follow every sample.

While a collector is collapsed or unreachable, absence is not read as
departure. When a host goes from online to offline, the collectors that wrote
about its MACs, addresses or key in the window before it was last seen are
looked up. If every one of them that reports presence is holding (operator
edits, the reconciler's marks and Fingerbank enrichment are not presence),
the change is held: no `device_offline` event, no webhook, no availability
row, and the host keeps its online state in the alert state. A host last seen
before the collector's last full cycle ahead of the trouble is not held:
a full cycle had already missed it, so its absence is real evidence. A cycle
counts as full when it is at or above the baseline, not merely above the
collapse threshold, so the devices a gradual decline drops before it crosses
the threshold stay held.

The hold ends in one of three ways. On a recovery the collector keeps holding
for `stale_after`. A device it reports again comes back with no event, and
one it still does not report has had a full stale window to reappear. On an
acceptance the hold ends at once. And no device is held longer than the
collapse window from when it was last seen, whatever the collector's state:
a source that alternates between failing and answering keeps restarting its
grace, but it cannot move a departed device's last sighting. In every case
the devices still missing get their own `device_offline` events and
availability rows, stamped when each was last seen, and the webhook receives
one summary instead of one notification each. If they come back later, their
returns are summarized the same way. The same goes for the first run after a
gap longer than the window (Tessera stopped, or the clock jumped forward):
every hold has ended by then, so the devices found offline are summarized
too, rather than each announced as if it had just left.

The tracker's clock never runs backward. A clock set back is absorbed into an
offset, so it cannot lengthen a grace or a hold. The entity layer itself is
unchanged: address aging stays a pure function of the log, so a replay never
depends on collector health.

### 4.6 Corrections

When an operator sets a device class, OS, model or hostname by hand, the manual
value wins (§3.2) and the verdict it displaced is kept (2.0 E7). The rebuild
works out what the host would show without the manual candidates, the same way
it works out the shown value: source precedence, the model specificity guard,
and for the class and OS the inference layer when no collector answered. The
result is stored in `displaced_verdicts` with its source, confidence and, for
an inferred verdict, the rules. It is part of the entity layer, so it is
rewritten from the log on every rebuild and survives one without being stored
anywhere else. It is recomputed with the running build's rules, so a rule fixed
since the override stops counting against itself. A row exists only while the
two disagree (case-insensitively for the free-text fields); an operator who
filled a gap has corrected nothing. Nor has a source that reported the
operator's value within one point of the value that beat it: one mDNS sweep can
carry a device's old and new answer at equal confidence, and without this rule
the row would appear and vanish with the sub-second order of each sweep. A display name is not tracked: it labels a
device and says nothing about how it was identified.

`GET /api/v1/corrections` lists the hosts and ranks rules by how often they
are overridden; a collector's own verdict is ranked under its source with no
rule. `GET /api/v1/corrections/report?id=…` builds a report for one host
(`internal/fixture/report.go`): its observations without the manual ones, as
a fixture whose expect block holds the operator's values, and issue text built
only from values the fixture's redactor has already rewritten. The redactor is
also given every hostname and display name the install knows, since a banner
can quote a neighbor, and so can the operator's own answers. A name, the device's own or a
neighbor's, whose every word is on a fixed list (device classes, protocols,
operating systems, common vendors and products, "tessera") is replaced only
where it is written as a hostname with a domain; "ubuntu" or "debian-server"
identifies nobody, and "Ubuntu" in a banner is evidence. Any other name is
replaced wherever it appears. Only the fixed lists count: words taken from the
network's own values never vouch for a name, because those values can quote
the name itself (an SNMP description that contains the hostname, a model typed
as "Brennick's iPhone"). The redactor registers every name before it rewrites
any text, in a fixed order, so a report is byte-for-byte the same each time. A hostname
correction is shown but not asserted, because the operator's name is not in the
evidence and no replay could produce its replacement. The fixture carries the
host's merge links, and offsets keep their sub-second part so a replay breaks
ties as the live install did. Values in the issue text are set as inline code,
with control and bidirectional characters removed. Both are
returned to the caller; nothing is sent anywhere. Hidden devices are never
shown to a viewer on either endpoint.

---

## 5. Configuration and defaults

Defaults are chosen to be gentle and to work unattended: 20 probes/second and a
15-minute cycle. The observation log is bounded by compaction — repeated
identical facts collapse to their first and last sighting — not by age: there is
no time-based retention, so a fact about a device stays until the device is
forgotten (manually, or by the opt-in `forget_dormant_days`).

The default TCP port list is **load-bearing**, not cosmetic. An identity probe
never opens a port the scan did not find, so a port missing from the list
silently disables the probe behind it — which has happened twice. The pairing
between ports and the probes gated on them is asserted by a test.

Everything else is configurable in the UI and persisted in the database; the YAML
file carries only what must exist before the database does.

---

## 6. Confidence

**Confidence is a claim about evidence, not a lever for winning arguments.** The
single most important convention in the project: if a value is losing when it
should win, fix the ordering or add a precedence rule — never inflate the number.

Two disciplines follow from it.

**Provenance over weight.** Where several weak signals are combined, confidence
scales with how many *independent* signal categories agree, not with raw vote
count. One lone hint stays low; three independent signals that agree are
genuinely trustworthy.

**Randomized MACs are de-weighted.** A locally-administered MAC is not a stable
identity — phones and laptops rotate them per network by default. Identity claims
resting on one are discounted, and a vendor derived from one is discarded
entirely, because the OUI is synthetic.

---

## 7. Third-party enrichment and privacy

Tessera makes **no outbound connection that the operator did not configure**. No
telemetry, no phone-home, no update checks.

Fingerbank, the one third-party enrichment, is **off by default** because using
it sends DHCP fingerprints to a third party. When enabled it is rate-governed,
and an offline local-database mode exists that sends nothing at all.

Observation data never leaves the host except through explicitly configured,
opt-in lookups.

---

## 8. Identification

The subsystem that decides *what a device is*. Also the place where the
project's standards are least negotiable, because a wrong answer here is
invisible to the person it misleads.

### The device-class vocabulary

`device_class` is a controlled vocabulary (`internal/deviceclass`), normalized at
the fold rather than at emission — collectors disagree on spelling and
third-party enrichment has its own taxonomy, so the one place every value passes
through is the only place a vocabulary can be enforced. Because entities rebuild
from the log, a normalization added today corrects every stored classification on
the next reconcile, with no migration.

**Few classes; models carry specificity.** A Raspberry Pi is a `computer` whose
model says Raspberry Pi. The class is for grouping and the model is for detail,
and the bar for adding a class is that it must change what an operator would DO
with the device — `printer` and `camera` clear it, `smart light` does not.
`decoy` (2.0 E3) clears it on the response alone: never probe it, and treat any
device that talks to it as suspect.

**Families are the mosaic's glazes.** The interface groups the vocabulary into
seven families (`deviceclass.FamilyOf`): infrastructure, compute, personal,
media, IoT and VoIP, printers and cameras, and not yet identified, plus `decoy`,
which is drawn as a decoy rather than glazed. A test fails if a class has no
family, so a new class cannot reach the floor as an unglazed tile by accident.

### Attributes that carry identity

`device_class`, `os_guess` (the OS family or name), `os_version` (the release,
contested separately), `model`, `oui_vendor`, `dhcp_fingerprint`, `dhcp_vendor`,
`hostname`, `service_banner`, `open_port`, `tcp_behavior`.

`os_guess` and `os_version` are deliberately separate. They arrive from different
sources at different strengths — a service type says "macOS" while only a direct
probe says "26.6" — and folding them into one string let the weaker, more
numerous bare guesses beat the versioned ones. A version attaches only when its
own source also stated the winning `os_guess`, so a release derived for one
family can never be printed against another.

### Naming (2.0 E5)

Three rules decide how a vendor and a model are shown (`internal/naming`). All
three run in the reconciler, on its in-memory copy of each value: the
observation log keeps exactly what a collector reported, and because the
entities carry the result, `tessera diff` shows every effect of a naming change
as a moved `model` or `vendor`.

- **A component is not the device.** A model whose first words are the name of
  a chip or radio-module maker (`componentMakers`) says what is inside the
  device. It contributes no candidate, like a device class that normalizes to
  nothing, so any product name for the device wins whatever its rank, and with
  none the model is left empty and the hardware line falls back to the class.
  Measured on the QA network: a controller's fingerprint database, keyed on a
  module maker's OUI, gave the module's chip family as the model of several
  unrelated devices. A value an operator types is kept. The table lists only
  companies that sell nothing but chips, modules and their development boards
  under their own name, and whose name is not an ordinary word or another
  company's: a wrong entry would empty the model of a real product.
- **Legal suffixes are stripped from vendor names** (`Inc.`, `GmbH`,
  `Co., Ltd.`, `GmbH & Co. KG`, in any case, with or without periods, commas
  or spaces, including Unicode spaces, between them), only from the end and
  never down to nothing; an `&` or `-` left dangling goes with the suffix. The stored and shown
  vendor is the stripped one. Inference still reads the registry's full name,
  so a vendor rule written against it keeps matching.
- **The specificity guard.** A model value that is a less specific form of
  another candidate never wins over it, whatever the ranks or the
  source-precedence setting. "Less specific form" is defined on words (runs of
  letters and digits, compared without regard to case): fewer words, all of
  them found in the other value in the same order. "Widget 4K" yields to
  "Widget 4K (3rd generation)"; "Phone 7" does not yield to "Phone 7a", because
  a word must match whole. Two values with the same words are left to the
  ranking. Only live evidence can take over: a candidate whose decayed
  confidence is below the conflict floor (10) is not considered, so one weak,
  old, longer report cannot hold the model against fresh ones. When the guard
  does override the ranked winner, a model conflict is opened between the
  value shown and the ranked one, so the override is visible and correctable;
  when the more specific value wins on rank anyway, a vaguer form opens no
  conflict. A manual model is exempt: an operator who shortens a model has
  corrected it. The floor has hysteresis: a value reported more than once
  keeps its claim down to a quarter of the floor (2.5), so a value from a
  source that reports about weekly no longer flips back and forth with a
  vaguer one as it decays between reports. A one-off report still needs the
  full floor.
- **A model is cleaned before it is folded.** Control and format characters
  (a NUL, a line break, a bidi override, a zero-width joiner) become spaces,
  and runs of white space collapse. A model that is nothing else is no
  candidate.
- **A module maker gives way to the device's maker.** A device built around a
  radio module carries the module maker's OUI, so the registry names the
  module maker as its vendor. When the device's model begins with the name of
  a company the registry gives for another device on the same network (the
  whole name, or its first word when the rest is a generic corporate word
  such as "Technologies" and only one known company has that first word),
  that company is shown as the vendor. Otherwise the module maker stays.

### The confidence ladder

Roughly, strongest first:

| Confidence | Signal |
|---|---|
| 90 | Proxmox VE login page → identity + version |
| 90 / 86 | Windows release + build from an NTLMSSP challenge |
| 88 | mDNS `model=` exact match → precise marketing name |
| 88 | macOS / tvOS release derived from an AirPlay build string |
| 88 | ESPHome firmware (answered `/events`) |
| 85 | Controller-reported gear model |
| 82 / 78 | Media probe model / device class |
| 80 / 62 | Debian release **stated** in an SSH banner / Ubuntu release **inferred** |
| 75 | Controller client fingerprint |
| 65 | lockdownd listening → iOS family (port only: capped, see below) |
| 55–70 | mDNS service types, SSDP, SNMP `sysDescr` |
| 30–80 | Generic inference (below) |
| 30 | TCP behavioral fingerprint — deliberately weak |

**The intent worth preserving:** a device's *self-report* outranks a *vendor's
guess about it*. That is why a laptop shows its real model rather than a
controller's stale fingerprint.

**Ports are evidence, not identity (2.0 E3).** The confident band starts at 70
(`observation.ConfidentBand`, the interface's "high"). A verdict that rests on an
open port alone, with no banner, title, certificate or protocol answer behind
it, is capped at 65 (`observation.PortOnlyCap`): a decoy opens ports precisely
to look like the services behind them. The cap applies when the prober emits a
verdict and again at the fold, so what older builds logged is capped on the next
reconcile. Two audits enforce it. Every prober verdict is registered with what it
rests on (`collector/active/verdicts.go`), and a source scan fails on an
unregistered one. The inference port votes are a table (`portRules`) that a test
runs one rule at a time and all at once against the band. A decoy also gets no
class or OS inferred from its ports at all.

### The generic inference layer

A last-pass classifier for hosts the authoritative collectors left unclassified.
It combines weak-but-cheap signals — open ports, banners, OUI vendor, hostname,
DHCP vendor class, TCP behavior — and votes, with confidence scaled by
independent agreement per §6.

**It runs only where an authoritative collector left the attribute empty.** That
single property is what lets inference safely reach the high confidence band: it
can never override a real classification, only fill a gap. If you change
inference to compete with collectors rather than fill gaps, that safety property
is gone and the ceiling must come down with it.

### Refusing to answer

The identification code refuses more often than it guesses, and each refusal is
deliberate:

- Windows build 26100 renders `11 24H2 / Server 2025`, because it genuinely is
  both and picking one would be a coin flip presented as a finding.
- OpenSSH `9.0p1` is absent from the Ubuntu release table because two releases
  shipped it. RHEL and CentOS strip the marker entirely and get no version.
- An unmapped Apple build series returns nothing, so a future release reads as a
  bare OS name rather than a wrong version.
- tvOS builds are looked up rather than computed; the arithmetic that works for
  macOS produces releases that do not exist.

**A missing value is a gap. A wrong value is a lie the operator cannot catch.**

### Bundled lookup tables

The Apple model table is embedded and can be refreshed by replacing the file.
Its provenance and license are recorded in [NOTICE.md](NOTICE.md). Tessera
bundles no Ubiquiti data; UniFi names and port counts come from the controller
and the optional device-list download (§4.3).

---

## 9. Storage

SQLite, forward-only migrations, pure-Go driver. Migrations are numbered and
never edited once released; a schema change is a new file.

Secrets are encrypted at rest with a master key from the environment or a
0600 key file in the data directory. Secrets never appear in YAML and never in
logs.

---

## 10. Operational conventions

- **Read-only toward the network.** Tessera observes and probes. It never writes
  to devices, switches, controllers, or DHCP. No Wake-on-LAN, no config push.
  Exports are files.
- **No panic crosses a goroutine boundary.** Collectors recover their own panics;
  one bad packet must never take down the daemon.
- **No silent caps.** If a limit truncates results, it is logged. Silent
  truncation reads as "covered everything" when it did not.
- **Comment the why.** The codebase explains non-obvious decisions inline,
  including the measurements behind them. Match that density — it is the
  project's most valuable asset and the reason changes here are reviewable.
- **No references to other codebases or products.** State the fact and the
  measurement; do not attribute them to another project, including the
  maintainer's own. A reference a reader cannot follow is a dangling pointer, and
  the measurement is complete without it. Technical citations a reader *can*
  follow — RFCs, vendor specifications, upstream projects — are encouraged.
  The product-name check is enforced by CI.
- **Clean room.** Detections, identifiers and naming rules are written from
  public specifications and from Tessera's own measurements, and those
  measurements are recorded as fixtures. Nothing is ported from, quoted from or
  attributed to another product, including the maintainer's own. The fixture is
  what makes a rule reviewable; a rule with no public source and no fixture
  behind it has no evidence a reviewer can check. Enforced by review; no
  automated check can tell where a rule came from.
- **RBAC:** three roles — `admin` (everything, including settings and
  credentials), `operator` (curation only), `viewer` (read-only). Curation writes
  are audited.

---

## 11. Building and testing

```sh
go build ./...                              # build
go test ./...                               # full suite
go vet ./...                                # vet
for f in internal/web/assets/*.js; do node --check "$f"; done   # UI syntax (no build step)
node --test 'internal/web/jstest/*.test.mjs'                     # UI logic (appearance, mosaic, ledger)
```

**Run all five before committing.** The UI has no build step, so a syntax error
in `app.js` is only caught by the fourth command. The mosaic's tile classes,
screen-reader labels, keyboard movement and list sorting live in `mosaic.js`,
and the device ledger's claim wording and markup in `ledger.js`, both with no
DOM dependency, so the Node tests cover them without a browser.

```sh
go build -tags pcap ./...                   # capture-enabled build
./tessera demo -full                        # seed an invented network into ./tessera-demo
goreleaser release --snapshot --clean       # packages into dist/
```

`demo -full` populates an entirely synthetic 25-device network. Use it to explore
the UI, and never a real network's data — a screenshot of a live inventory is a
floor plan of somebody's home.

---

## 12. Where to start reading

| Path | Role |
|---|---|
| `internal/observation/` | the observation type, valid sources and attributes, the sink every collector writes through |
| `internal/reconcile/engine.go` | the fold from observations to entities |
| `internal/reconcile/score.go` | confidence decay and winner selection |
| `internal/reconcile/identity.go` | keys for hosts with no MAC: shared identifiers, grouping, anchoring (§3.5) |
| `internal/reconcile/inference.go` | the voting classifier |
| `internal/collector/active/` | the prober and the identity probes |
| `internal/exclusion/` | exclusions: target parsing, the prober's guard, reach applied to hosts |
| `internal/decoy/` | the suspected-decoy heuristic and its suggestions |
| `internal/collector/passive/` | packet parsers |
| `internal/store/sqlite/` | storage and migrations |

Start with `observation.go` and `engine.go`. Everything else is a producer or a
consumer of what those two define.
