# Contributing to Tessera

Thanks for considering it. This document exists because Tessera holds a stricter
line than most projects on **what counts as knowing something**, and that line
was previously enforced in review without ever being written down. That is not
fair to anyone submitting a patch, so here it is.

Read [ARCHITECTURE.md](ARCHITECTURE.md) first — particularly §2 (the one rule)
and §6 (confidence). Most review comments on this project trace back to one of
those two sections.

---

## Before you send anything

Run the five commands. All five, every time:

```sh
go build ./...
for f in internal/web/assets/*.js; do node --check "$f"; done
node --test 'internal/web/jstest/*.test.mjs'
go vet ./...
go test ./...
```

The UI has no build step, so that second command is the only thing between a
typo in `app.js` and a blank page. The third runs the UI logic tests under
Node. CI runs the same five plus a `gofmt -l` check and a `-tags pcap` build.

If you change the interface, also run the accessibility audit against a
synthetic sandbox; [`docs/accessibility-2.0.md`](docs/accessibility-2.0.md)
says how. It needs Chrome, so CI does not run it.

---

## The evidence standard

This is the part that differs from most projects.

### Absence is never a fact

A timeout, a non-response, a closed port, a failed probe: these record
**nothing**. Never an observation saying "device is not X" or "the service is
absent".

You cannot distinguish a device that is off from one that is firewalled from one
that was busy. A negative observation asserts something you did not witness, and
once it is in the log the reconciler will happily reason from it.

### Refuse rather than guess

When the evidence supports two answers, say both or say neither. When it
supports none, return nothing.

The codebase already contains the worked examples, and they are the standard to
match:

- Windows build 26100 renders `11 24H2 / Server 2025`. It genuinely is both, and
  naming one would be a coin flip presented as a finding.
- OpenSSH `9.0p1` is deliberately absent from the Ubuntu release table because
  two releases shipped it. The lookup returns nothing rather than picking.
- An unmapped Apple build series returns an empty version, so a future macOS
  reads as bare `macOS` rather than as a wrong number.

**A missing value is a gap. A wrong value is a lie the operator cannot catch** —
they have no independent way to check, which is the entire reason they are
running Tessera.

### Confidence is a claim about evidence, not a lever

Every observation carries a confidence, and it means *how much this source's
evidence supports this specific assertion*. It does not mean "how much I want
this to win".

If your value is losing to a worse one, the fix is a source-precedence rule or
a correction to the ordering — **never a bigger number**. Inflating confidence to
win an argument corrupts the one signal the whole reconciler runs on.

Two conventions follow:

- Where several weak signals combine, confidence scales with how many
  *independent* categories agree, not with raw vote count.
- A device's **self-report** outranks a **vendor's guess about it**. A laptop
  saying what it is beats a controller's fingerprint of it.

### Comment the why, not the what

The comment density here is higher than usual and that is deliberate. Explain
the non-obvious decision, and **record the measurement behind it** where one
exists:

```go
// THE PORT IS NOT ALWAYS 49152, and hardcoding it is why this probe returned
// nothing for every Mac on the network. Measured 2026-08-14 against two Macs:
//
//	GET http://<mac>:7000/info
//	  osBuildVersion = 25G76   model = Mac16,8
```

That comment is worth more than the code under it. Anyone can re-derive the
parsing; nobody can re-derive which port a Mac answers on without the hardware.

---

## Adding or changing a detection

The most likely contribution, and the most welcome one. Also the easiest to get
subtly wrong.

**There is a full recipe:** [docs/adding-a-detection.md](docs/adding-a-detection.md)
— where a probe lives, what the confidence bands are claiming, the port gate that
has silently killed two probes, and how to test a device the maintainer does not
own. Start there; the rest of this section is the short version.

**Say what you measured.** Not "Reolink cameras expose port 8000" but what you
saw, on what device, on what date. If you inferred rather than observed it, say
so — an honest inference is fine, an inference described as a measurement is not.

**Write it clean-room.** A detection comes from a public specification or from
Tessera's own measurement, captured as a fixture. Never from another product's
code or rule tables; see [Clean room](#clean-room-where-a-rule-may-come-from).

**Mind the port gate.** An identity probe never opens a port the TCP scan did not
find. If your probe targets a port that is not in the default list
(`config.Default()`), it will compile, pass tests, and **never run**. This has
happened twice in this project's short history. There is a test asserting the
pairing; extend it.

**A silent probe is indistinguishable from a broken one.** Before concluding a
detection works, confirm the probe actually executed — an empty debug log is a
finding, not a dead end. On a running instance, `GET /api/v1/coverage` lists
every inference rule and identity probe with whether it has ever fired there.
A new inference rule goes in the catalog in `internal/reconcile/rules.go`; a
test fails until it does.

**Test the refusals too.** A detection PR should assert what your code declines
to answer, not only what it answers. Refusals are where this project's value
lives.

### Capture a fixture instead of describing the problem

The best thing you can send is a **regression fixture**: the observations your
device actually produced, plus what Tessera should conclude from them. It is
worth more than a description, because it becomes a permanent test running on
machines that will never see your hardware.

```sh
tessera fixture -subject 192.0.2.42 -note "Reolink RLC-810A, firmware 3.1.0"
```

That writes a `.json` file, **redacted by default**: hostnames replaced,
addresses renumbered into documentation ranges, MACs reduced to their vendor
prefix, and operator notes and tags dropped. Subnet structure and the
MAC-to-address relationships are preserved, so the fixture still reconciles the
way the real thing did. Read the file before sending it — it is short, and you
should be able to satisfy yourself that nothing of yours is in it.

The `expect` block records **what Tessera does today**, not what it should do:

- If your device is identified correctly, leave it. The fixture locks that in,
  and anyone who breaks it later finds out in CI.
- If it is not, **edit `expect` to the right answer**. The fixture becomes a
  failing test that describes the bug precisely, which is the most useful bug
  report this project can receive.

Drop it in `internal/reconcile/testdata/fixtures/` and run
`go test ./internal/reconcile/`.

If you already corrected the device in Tessera, by setting its class, OS, model
or hostname by hand, use **Report this** in its ledger instead. It downloads the
same kind of redacted fixture with your corrections already in `expect`, and
issue text that sets out what Tessera concluded and what you set.

### Proposing a new device class

The class vocabulary is intentionally small and lives in
[`internal/deviceclass`](internal/deviceclass/deviceclass.go). Models carry
specificity: a Raspberry Pi is a `computer` whose *model* says Raspberry Pi, not
a class of its own.

The bar for a new class is explicit:

> **It must change what an operator would DO with the device**, not merely what
> it is.

`printer` and `camera` clear that bar — you treat them differently. `smart light`
does not; it is an `IoT device` with a model. Classes are a shared namespace and
every addition is a coordination cost on every collector and icon mapping; a
model is just a string the device reported about itself.

Two mechanical consequences:

- **A test enforces this.** `TestEmittedClassesAreInTheVocabulary` scans the
  source for the class literals Tessera emits and fails on anything outside the
  vocabulary. If you need a class that does not exist, add it to the package
  deliberately — do not invent one at the call site, which is how the previous
  vocabulary forked into `NAS`/`nas` and `switch`/`UniFi Switch`.
- **Normalization happens at the fold, not at emission.** Third-party enrichment
  has its own taxonomy, so `deviceclass.Normalize` maps what it recognizes and
  passes through what it does not — losing a real answer to enforce tidiness
  would be the wrong trade. Your collector should still emit a canonical value.

---

## Keep other projects out of the comments

**Do not reference other codebases, products, or prior implementations in
Tessera's source, comments, commit messages or docs.** Not by name, not by
internal type name, not as "ported from X" or "X learned this the hard way".

This applies to the maintainer's own other work as much as to anyone else's, and
several such references were removed from this repository for exactly that
reason.

The rule is not about credit or secrecy. It is about the reader:

- **A reference nobody can follow is a dangling pointer.** A comment saying "this
  mirrors X's approach" is unusable to someone without access to X, and every
  reader of a public repository is that someone. The project already learned this
  from ~190 `§` markers pointing at a specification that was not in the tree.
- **The measurement stands on its own.** "Macs answer `/info` on port 7000,
  measured 2026-08-14" is a complete and checkable statement. Attributing it adds
  nothing a reader can act on, and quietly implies the fact needs an authority
  behind it rather than evidence.
- **Attribution ages badly.** The other codebase changes; the comment does not.

So state the fact, the measurement, and the date. If a lesson came from
somewhere else, keep the lesson and drop the source:

```
✗  Ported from <other project> 1.5, where the caps were evaluated only inside
   the read loop.
✓  Evaluating the caps only INSIDE the read loop is not enough: a device that
   connects and then says nothing never reaches the check that would stop
   waiting for it.
```

(The example is written that way on purpose — CI greps for the real names, so a
document illustrating the rule must not violate it.)

### Clean room: where a rule may come from

Every detection, identifier and naming rule in Tessera comes from one of two
places:

- **A public specification** a reader can look up: an RFC, an IEEE registry, a
  vendor's published protocol or API documentation.
- **A measurement Tessera took itself**, recorded as a fixture (see
  [Capture a fixture](#capture-a-fixture-instead-of-describing-the-problem)) so
  the evidence lives in the tree next to the rule it supports.

Nothing is ported from, quoted from or attributed to another product, including
the maintainer's own. That covers code, rule tables, signature lists and naming
schemes, not only comments. If you know a fact because another tool showed it to
you, measure it again with Tessera, capture the fixture, and write the rule from
that.

Ordinary technical citations are fine and encouraged — RFCs, vendor
specifications, protocol documents, upstream projects whose data or behavior
Tessera depends on. The distinction is whether a reader can go and look.

CI enforces this with a grep. If you are adding a legitimate reference the check
trips on, say so in the pull request.

## Do not send us your network

Issues and pull requests are public and permanent.

Observation data, scan output, screenshots and fixtures from a real network are
**a floor plan of somebody's home**: hostnames carry family members' names, an
IoT subnet enumerates what is in which room, and MAC addresses are permanent
hardware identifiers.

Before attaching anything, replace hostnames, renumber addresses into
documentation ranges, and reduce MACs to their OUI — the vendor prefix is the
part identification actually uses. If a redaction would destroy the evidence,
describe the shape of the data instead.

For UI screenshots, use `tessera demo -full`, which seeds an entirely invented
network. Run it from the repository root, since `configs/demo.yaml` and the
`tessera-demo` directory it reads are relative to the working directory:

```sh
./tessera demo -full
./tessera run -config configs/demo.yaml
```

---

## Things Tessera will not do

Not "not yet" — these define what the project is, and a PR implementing one will
be declined regardless of quality:

- **Writing to the network.** No Wake-on-LAN, no config push, no DHCP writes.
  Read-only is the promise that lets someone run this on a production LAN
  without a change window.
- **Agents on endpoints.** Contradicts discovery-first at the root.
- **Cloud, SaaS, or telemetry of any kind.** No phone-home is a guarantee, not a
  default.
- **Active exploitation, credential testing, or vulnerability scanning.**
  Flagging a risky exposed port is in scope. Testing whether it is exploitable is
  not — it changes both the character of the tool and its legal posture.

If you want one of these, fork it. That is what the license is for.

---

## Commit messages

Look at `git log` and match it. Subject line says what changed; the body explains
**why**, and cites the evidence if the change rests on a measurement. A commit
whose body only restates the diff is a wasted opportunity — the diff is already
in the commit.

---

## Questions

Open an issue. "I do not understand why X works this way" is a legitimate issue
and usually means the comment above X is not doing its job.
