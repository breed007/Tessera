# Tessera 2.0 — Release Plan

> **Shipped as v2.0.0**, with the correction loop (E7) built rather than
> deferred. What changed for users is in
> [`release-notes-2.0.md`](release-notes-2.0.md). The rest of this document is
> the plan as agreed and is kept as written.

**Theme: a discovery tool that knows what to leave alone, can show how it knows
everything else, and looks like itself.**

Planned: 2026-12-08. Baseline: 1.1.2 (`main` @ `3298885`).
Companion documents: [`spec-2.0.md`](spec-2.0.md) (what each piece does, exactly)
and [`design-2.0.md`](design-2.0.md) (the interface).

Status: **agreed 2026-12-08** (decisions in §7); **shipped as v2.0.0**.

---

## 1. Why one release, and why 2.0

The work divides into an engine half (exclusions, identity, diff, coverage,
corrections) and an interface half (a full redesign). They are shipped together
because the engine half adds five new things an operator needs to see, and
designing those in the 1.x interface only to redesign them again would be paying
twice. The redesign is a break in what users see and in the default posture
(§5), which is what a major version is for.

**The cost, stated so it can be managed:** one large release can hide a
regression behind a hundred other changes. Two rules contain that.

1. **The engine lands before the interface depends on it.** Every engine
   milestone is merged, tested and run on the QA instance while the 1.x UI is
   still in place. A classification change is never debugged through a new UI.
2. **Every classification change is reviewed as a diff of a real database**
   (`tessera diff`, milestone E2), so a 2.0 regression is visible as a list of
   hosts, not a feeling.

---

## 2. Who it is for

The operator of a homelab or small network who runs a controller (UniFi today),
a hypervisor or two, and more IoT than they can name. Today that is one install.
Every milestone is judged by: does this make that install more right, or make it
easier to tell when it is wrong?

---

## 3. The diagnosis

**Tessera trips over things it should leave alone.** A gateway honeypot answers
on common ports (22, 80, 443 and 2222 on the author's network) and the gateway
logs every connection to it as a security detection against the connecting
client. Every Tessera sweep makes Tessera look like a compromised device. Nothing
in 1.x can stop a probe: the suppression that exists (`Ignored`, security
suppressions, forget, dormant prune) acts only after discovery.

**Identity falls apart off the local segment.** With no MAC — a routed VLAN, which
is every VLAN but its own as seen from an LXC — a host is keyed `ip:…`, and a
device that changes address becomes a new device. Many devices publish a stable
identifier of their own regardless; Tessera reads none of them as identity.

**There is no way to see what a change does to a real network.** The corpus
proves fixtures still pass. It says nothing about the 50 devices on the network
Tessera is watching.

**The interface is generic, and it is not Tessera's.** Summary cards over tables,
a dark terminal palette, monospace everywhere. Its icon and palette are borrowed
from a family of other products (the source says so in comments), which sits
badly with a project that is independent of them.

---

## 4. Milestones

Sizes are relative. Every milestone ends with a QA pass (§6) before the next
milestone that depends on it starts.

### Foundation

| # | Milestone | Size | Depends on |
|---|---|---|---|
| F1 | Independence and clean-room rules | small | — |
| F2 | Deferred 1.1.2 review items | small | — |

### Engine

| # | Milestone | Size | Depends on |
|---|---|---|---|
| E1 | `tessera diff` | small/medium | F2 |
| E2 | Exclusions | medium | E1 |
| E3 | Honeypots | small/medium | E2 |
| E4 | Identity without a MAC | medium/large | E1 |
| E5 | Naming quality | small/medium | E1 |
| E6 | Rule coverage and collector health | medium | F2 |
| E7 | Correction feedback loop (gated, §7) | medium | F2, E6 |

### Interface

| # | Milestone | Size | Depends on |
|---|---|---|---|
| U1 | Design system | medium | — (starts with F1) |
| U2 | Shell, network rail and the mosaic | large | U1 |
| U3 | Device ledger | medium | U2, E4 |
| U4 | Changes | small/medium | U2 |
| U5 | Keeping out: exclusions and accepted findings | medium | U2, E2, E3 |
| U6 | How Tessera sees: coverage and corrections | medium | U2, E6, E7 |
| U7 | Settings, accounts and setup | medium | U1 |
| U8 | Accessibility, phone width, dark mode audit | small/medium | U2–U7 |

### Release

| # | Milestone | Size |
|---|---|---|
| R1 | Policy defaults, `NOTICE.md`, upgrade path from 1.1.x | small |
| R2 | Release candidate on the QA instance for 7 days; full regression | — |

What each milestone delivers and how it is verified is in `spec-2.0.md`.

---

## 5. Default and policy changes

A major version is the place for these; each is an upgrade note.

- **First-run setup requires a token** for new installs. Existing installs keep
  their configuration (configs are `noreplace`).
- **A controller-declared honeypot is excluded from probing by default.** It is
  certain, and probing it can only cause harm.
- **The four `UNVERIFIED` entries in `NOTICE.md` are resolved** — licensed, or the
  files removed. 2.0 does not ship with any unresolved.
- **`/api/v1` stays stable.** New endpoints are additive under `/api/v1`. 2.0 is a
  major version for operators, not a break for integrations; `/api/v2` waits for
  a reason.
- **The 1.x `Ignored` flag becomes a `no-alert` exclusion** by migration, so
  nothing an operator suppressed reappears.

---

## 6. How the work runs

**Mike develops, Wes tests.** Per milestone:

1. Mike builds on a branch, with tests that fail without the change, and opens a
   pull request against `main`.
2. Wes runs a break-it pass on the branch: the milestone's verification list from
   `spec-2.0.md`, plus whatever he can find. Findings are fixed on the branch.
3. Merge. For engine milestones, the QA instances run the merged build, and a
   `tessera diff` of their databases against the previous build is read host by
   host before the next classification milestone merges.

**Test hosts.** Wes has SSH access to every Tessera test host, whether an LXC or
a Docker host, so he can deploy a build, read logs, restart the service and
inspect the database in place. Tessera's database is a SQLite file, not a server,
so "database access" means reading that file over SSH (`sqlite3` on the host, or
a copy pulled for `tessera diff`) and the read API with a viewer token. Host
names, keys and tokens live in the maintainer's local configuration, never in this
repository. Test hosts are only test hosts: the production homelab instance is
not on the list.

**Release gate (R2):** the release candidate runs on the QA instance for seven
days. Wes runs the full regression — fuzzing, the API abuse sweep, the race
suite three times, the three CI checks (build, vet and test; the
capture-enabled build; the goreleaser config check), an upgrade from a 1.1.2 database,
and a pass through every screen at desktop and phone width in both themes.

**Clean room.** Every detection, identifier and naming rule in 2.0 is written from
public specifications and from measurements taken by Tessera itself on the QA
instance, and those measurements are recorded in the code as fixtures. Nothing is
ported from, quoted from or attributed to any other product (`ARCHITECTURE.md`
§10, extended in F1).

---

## 7. Decisions (2026-12-08)

| Question | Decision |
|---|---|
| One release or two | One: 2.0 |
| Defaults (§5) | As proposed |
| Typeface | Atkinson Hyperlegible Next, one family, both themes (`design-2.0.md` §4) |
| Appearance | Light, Dark and System; System is the default and follows the browser |
| Named API consumers | Replaced with generic examples |
| The superseded 1.2 plan | Removed from repository history |
| QA access | SSH and database access to every test host (§6) |
| IPv6 | Not in 2.0 (§8) |
| Correction loop (E7) | Built if the QA instance has about five real manual corrections when E6 merges; otherwise deferred with F2's redactor fixes shipped alone |

---

## 8. Not in 2.0

| Item | Why |
|---|---|
| IPv6 visibility | Rare on home networks, and where it exists it is mostly addressing an ISP's modem assigns automatically. Worth less than any IPv4 milestone here. |
| Rule editor, rule-pack sharing | No audience yet. |
| TLS SNI / passive User-Agent | Packet capture is still off in shipped builds. |
| Monitoring expansion | The fastest way to be a worse LibreNMS. |
| A choice of typefaces | Cost multiplies across every screen and both themes; text size and density are offered instead (`design-2.0.md` §4). |
