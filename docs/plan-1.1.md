# Tessera 1.1 — Release Plan

> **Shipped 2026-08-26 as v1.1.0.** All five milestones landed. Two things are
> explicitly unverified and are recorded as such below: CI has never completed a
> run (GitHub Actions was in a declared major outage throughout), and none of the
> identification probes has been exercised against live hardware.

**Theme: make the project safe for other people to change.**

Planned: 2026-08-26. Baseline: 1.0.1 (`main` @ `738ef85`).
Audience for this release: **contributors, not operators.** Where a feature could
be built either for the person running Tessera or the person changing it, build
it for the person changing it.

---

## 1. The diagnosis

1.0.1 was the first release the author did not also consume. Everything before it
was built, validated and used by one person on one network; on 2026-08-26 the
repository went public and the audience changed underneath it.

Nothing in the codebase reflects that yet.

### The contribution that will actually arrive

Not a refactor, not a UI change. It will be some version of:

> *"I own a Reolink doorbell / a Windows Server box / a Pixel, Tessera calls it
> `IoT device`, here is a patch that identifies it."*

That is the path this release should optimise, because it is the only one that
arrives unprompted — and because **contributors own hardware the author does
not.** 1.0.1 shipped six identification probes that have never touched a real
device (§6). That debt is not payable alone: there is no Windows Server, no
Android handset and no ChromeOS device on the author's network. There are on
somebody's. The corpus in M2 exists to turn that from a liability into the
project's contribution mechanism.

### What stops that contribution today

**There is no CI.** No `.github/` directory at all — no workflow, no PR checks,
no issue templates. A pull request touching `inference.go` is validated by the
maintainer running four commands by hand, or not at all.

**A detection change cannot be proven safe.** There is no fixture corpus. The
only way to know a new rule did not break an existing classification is to own
the affected device. A corpus like this is easy to defer and expensive to
lack, because the failure it prevents is invisible: a change that is correct in
isolation, silently breaking a classification nobody here owns the hardware to
notice.

**The project's standard is unwritten.** Tessera holds an unusually strict line —
absence is never a fact, confidence must stay honest, refuse rather than guess,
comment the *why*. Every one of those is real and enforced in review. None of
them is written down anywhere a contributor can read. A standard that lives only
in the maintainer's head reads to an outsider as arbitrary rejection.

**The device-class vocabulary has already forked.** §5.4 called it "uncontrolled
free text". Reading the actual emitted strings, it is worse than that:

| Collision | Strings in the tree today |
|---|---|
| case | `NAS` / `nas`, `server` / `Server` |
| synonym | `media server` / `MediaServer` / `media / TV device` |
| vendor-prefixed generics | `switch` / `UniFi Switch`, `router / gateway` / `UniFi Gateway` |
| granularity | `computer` / `single-board computer` / `SBC` |

**This got worse during 1.0.1, not better.** `garage door controller`,
`thermostat`, `smart light` and `smart plug / switch` were all added by the
identification work with no central definition — because there is nowhere to put
one. Four new classes entered a taxonomy that already could not agree with
itself. A contributor adding a fifth will fork it again, correctly following the
example of the code around them.

**`gofmt` drifts across 15 files.** Trivial in isolation; permanent diff noise on
every contributor patch that touches them, and it makes a formatting gate
impossible to enforce until it is fixed.

**A security researcher has no disclosure path.** Tessera ships an NTLM
negotiator, two TLS clients with verification disabled, and several hand-rolled
binary parsers. There is no `SECURITY.md`.

### The subtler problem: the engine cannot explain itself

`inferIdentity` votes across six signal categories and returns a device class and
an OS. It records **no trace of which rule produced them.** The observation log
gives full provenance for *sources*, and the 1.0 UI can already say which
*signal* won — but a contributor debugging "why does my doorbell come out as a
camera" has no way to ask which rule fired.

That is the missing rung, and it gates everything downstream of it: you cannot
offer to generate a rule from an operator's correction until you can say which
rule was wrong in the first place.

---

## 2. Milestones

Ordered by dependency. M1 unblocks enforcement; M3 must land before M2 freezes
fixtures, or every fixture churns when the vocabulary is normalised.

### M1 — CI, and the gate that makes review mechanical · *small* · **shipped**

- `gofmt -w` the 15 drifted files as a standalone commit, so the noise lands once
  and never appears in a contributor diff again.
- `.github/workflows/ci.yml` running the project's own four-step cadence on every
  PR and push to main: `go build ./...` → `node --check app.js` → `go vet ./...`
  → `go test ./...`, plus a `gofmt -l` check that fails on non-empty output.
  Build the `pcap` tag too — nothing currently compiles it, and it is the build
  most likely to rot unnoticed.
- `SECURITY.md`: what Tessera does on a network, what is in scope, and how to
  report privately.
- `CONTRIBUTING.md`: **the evidence standard, stated plainly.** Absence is never a
  fact. Refuse rather than guess. A confidence number is a claim about evidence,
  not a lever to win a fight. Comment the why. This is the highest-value prose in
  the release — it converts unwritten review criteria into something a
  contributor can meet before submitting.
- Issue templates, including a **"device not identified"** template that asks for
  the fixture from M2 rather than a prose description.

*Verify:* `gofmt -l` clean and every check green locally. **CI execution unverified** — GitHub Actions was in a declared major outage when M1 landed, so no run has yet completed. Re-check once it clears; the workflow has never been observed running.

### M2 — The identification regression corpus · *medium* · **shipped**

Tessera has a structural advantage here: **the observation log is already a
replayable fixture.** A slice of the log plus the entities it should
fold into is a complete, deterministic test of the entire identification path —
no network, no hardware, no mocking.

- Fixture format: a set of observations + the expected entity output.
- Replay harness: fold every fixture through the real reconciler and assert the
  resulting entities. Runs in CI on every PR.
- `tessera fixture capture` — export a fixture from a live install, so a
  contributor can send the evidence for a device they own and the maintainer can
  regression-test hardware they will never possess.
- Seed the corpus from `demo -full` plus captures of the author's own network.

**REDACTION IS NOT OPTIONAL AND MUST BE THE DEFAULT.** A fixture from somebody's
network is a floor plan of their house: hostnames carry family members' names,
the IoT subnet enumerates what is in which room, and MACs are permanent hardware
identifiers. This project spent an hour of history rewriting on 2026-08-26
removing exactly that class of data from its own past — and a dashboard
screenshot would have published more than the code ever did. Asking contributors
for fixtures without redaction would rebuild that problem as a public intake
funnel.

Capture must therefore, by default: drop hostnames and instance names, renumber
addresses into documentation ranges, and reduce MACs to their OUI (which is the
part identification actually uses). `--no-redact` may exist for local use; it
must never be the default, and the emitted fixture should record which mode
produced it.

*Verify:* done. Capture from a live install round-trips — redacted fixture replays to the same identification — and the corpus was proved to FAIL by temporarily removing the os_version corroboration guard, which surfaced as `os_version = "26.6", want ""` on the fixture written for it.

### M3 — A canonical device-class vocabulary · *small/medium* · **shipped**

- Constants for the vocabulary, and a normaliser applied at the fold step.
- A test that **fails when any collector emits a class outside the set** — so the
  taxonomy cannot fork again, including by the maintainer.
- Resolve the collisions listed in §1.
**Granularity — decided 2026-08-26: fewer classes, models carry specificity.**

`single-board computer` and `SBC` collapse into `computer`; a Raspberry Pi is a
`computer` whose *model* says Raspberry Pi. The same reduction applies to
`smart light`, `smart plug / switch` and `thermostat` — all `IoT device` with a
model — and to `media server`, which is a `server`.

The reasoning, which contributors will need when they want to add a class:

  * **The class is for grouping; the model is for specificity.** "Show me every
    computer" is a question worth answering. "Show me every single-board
    computer" is answerable by filtering models, and does not justify splitting
    the axis everything else groups on.
  * **Classes are a shared namespace; models are not.** Every new class is a
    coordination cost on every collector and every icon mapping. A model is just
    a string a device reported about itself.
  * **A wrong class is worse than a vague one.** Misfiling a device between two
    near-identical classes is a defect; calling it `computer` when it is a Pi is
    merely less specific, and the model still says so.

The bar for a new class is therefore explicit: **it must change what an operator
would DO with the device**, not merely what it is. `printer` and `camera` clear
that bar. `smart light` does not.

A pleasant property of the architecture: entities are rebuilt from the log, so
**no migration is required.** Normalising at the fold retroactively fixes every
stored classification on the next reconcile.

*Verify:* done. `TestEmittedClassesAreInTheVocabulary` scans the source and was proved to fail on a planted class; the demo inventory folds to 14 classes with zero case or synonym collisions; and a `vocabulary-normalised` fixture pins the four collision shapes in the corpus.

### M4 — "Adding a detection", written down · *medium* · **shipped**

The recipe, as documentation, derived from the five probes added in 1.0.1:

- Where the seams are: probe → findings → emit → confidence → port gate.
- **The confidence ladder as policy rather than folklore** — why a device's
  self-report outranks a vendor's guess about it, why inference may reach the
  high band only because it can never override a collector, and what each band
  is claiming about evidence.
- The port-gate rule and why it bites: a probe gated on a port absent from the
  default list is silently dead. This has now happened twice.
- How to test without the hardware, via M2.
- The refusal discipline, with the worked examples the code already contains:
  build 26100 is ambiguous and says so; OpenSSH 9.0p1 is omitted because two
  Ubuntu releases shipped it; an unmapped Darwin major returns nothing.

*Verify:* **written, not verified.** Every factual claim was checked against the tree (file sizes, test names, confidence constants, the ten insertion points), and one number was wrong and corrected. But no contributor has used it to add a detection, so it documents a path rather than a tested one. The document says so in its own closing section.

### M5 — Let the engine explain its own decisions · *medium* · **shipped**

- Persist the **matched rule**, not just the winning source, for inference-derived
  classifications.
- Surface it in the host detail and the API, extending the existing "how this was
  identified" trail down to rule granularity.

Contributor-facing first: it is the difference between "my doorbell is wrong" and
"my doorbell is wrong *because the camera-vendor rule fires on Reolink before the
doorbell rule is reached*" — the second is a patch, the first is a bug report.

It is also the prerequisite for the correction feedback loop, which is
**deliberately not in this release** (§3).

*Verify:* done, and the verification found a defect. Every inferred class in `demo -full` now reports its rules — but the first run showed only one host inferring anything, because the demo seeded an explicit class for nearly everything, and the one rule recorded was thinner than expected. Both traced to the same cause: the synthetic MACs used `aa:bb:cc`, whose locally-administered bit is set, so all 28 interfaces read as randomized and every vendor was discarded by §6. Remapped to the RFC 7042 documentation range; vendor rules now fire, and a `inference-names-its-rules` fixture pins the two-category result.

---

## 3. Not in 1.1

| Item | Why |
|---|---|
| **Correction feedback loop** (§5.7) | The strongest item on the roadmap, and an *operator* feature. This release is for contributors; shipping it here would be scope creep against the release's own stated audience. M5 is its prerequisite — build that, then do this properly in 1.2. |
| Non-Apple exact-model table (§5.2) | Large, and it is precisely the licensing trap `NOTICE.md` already documents. Solving it means acquiring several more `UNVERIFIED` entries. |
| TLS SNI / passive User-Agent (§5.1) | Real signals, but both are pcap-gated and the shipped build has capture off. Would deliver strong detection most installs cannot use. Revisit if that changes. |
| Rule editor UI | A user-editable rule store is a footgun without a corpus to validate against: a rule set that fails to decode as a unit takes every rule with it, and the self-checks pass vacuously because nothing is left to check. Not before M2 exists. |
| Rule-pack sharing / marketplace | Audience mismatch — rule distribution serves fleet operators, and this release is for contributors. |
| Monitoring and alerting expansion | The fastest route to being worse than LibreNMS at LibreNMS's job. |

### Permanently out of scope

Not "deferred" — these define what Tessera is, and the first will be requested
repeatedly:

- **Writing to the network.** No WoL, no config push, no DHCP writes. Read-only
  is the promise that lets this run on a production LAN without a change window.
- **Agents on endpoints.** Contradicts discovery-first at the root.
- **Cloud, SaaS, or telemetry.** No phone-home is a stated guarantee.
- **Active exploitation, credential testing, vulnerability scanning.** Port-risk
  flagging is the right side of that line; crossing it changes both the tool's
  character and its legal posture.

### Reconsidered, but still not now

**IPv6.** Deferred 2026-07-09 on solo-operator grounds. That reasoning is
weakening — home labs are increasingly dual-stack, and "discovery-first IPAM that
cannot see half your address space" is a harder sell to a stranger than it was to
the author. Not 1.1, but it should stop being treated as settled.

---

## 4. Minor items

- Resolve the four `LICENSE: UNVERIFIED` entries in `NOTICE.md`; the
  Ubiquiti-derived `fingerprint_devices.json` first. Now actively redistributed.
- Fuzz target on `parseNTLMChallenge` — hand-rolled binary parsing, public repo.
- SNMP `sysDescr` → name + version, finishing §5.5. The last place an OS name can
  be a paragraph of raw text.
- `demo -full` marks nothing Expected, so the triage workflow never shows its
  resting state.
- ~~Decide whether `TESSERA-CONTEXT.md` belongs in a public repo.~~ **Done
  2026-08-26:** adopted as `ARCHITECTURE.md`, rewritten for an outside reader.
  This turned out to matter more than a tidy-up — see §7.
- `CODE_OF_CONDUCT.md`.

---

## 5. The dangling-reference problem (resolved)

Adopting the architecture document surfaced something the audit missed: **roughly
190 `§` markers across the source and docs pointed at a specification that was
never in the repository.**

`// §4.2: read-only, no raw sockets`, `// Confidence follows §6`, `// human
annotations are authoritative (§3.2)` — these are load-bearing comments on the
project's least obvious decisions, and until now a contributor had no way to
resolve any of them. The most-referenced markers were §3.3 (22 uses), §6 and
§3.2 (18 each), and §4.2 (16).

`ARCHITECTURE.md` adopts that numbering exactly, so every existing reference
resolves without touching a line of code. The `§M7`–`§M12` markers are a separate
case — they referenced pre-1.0 development milestones rather than a spec, and are
noted as historical and retired on contact.

This is the clearest single illustration of why 1.1 is aimed where it is. The
comments were always excellent; they were addressed to someone who already knew
the answers.

## 6. Owed from 1.0.1

**Six identification probes have never run against live hardware.** The parsers
are tested against measured wire shapes; nothing has been exercised end to end
from Tessera against a real device. Carried forward, unchanged, and the reason
M2 exists in the form it does.

Needed, and not all locally available: a Windows host with 445 or 3389 open, a
Proxmox hypervisor, a Mac with AirPlay Receiver on (port 7000), a Debian and an
Ubuntu host, an ESPHome board, and an iPhone with Wi-Fi sync enabled.

---

## 7. Order of work

1. **M1** — unblocks enforcement for everything after it.
2. **M3** — before M2, or every fixture churns when the vocabulary normalises.
3. **M2** — the centerpiece; nothing else is safe without it.
4. **M4** — documents the path M2 makes testable.
5. **M5** — independent; can run in parallel from the start.

The minor items land alongside; the `NOTICE` entries should not wait for a
release.
