# Adding a detection

How to teach Tessera to recognize a device it currently gets wrong.

This is the most likely contribution to this project and the most welcome one,
because **contributors own hardware the maintainer does not**. It is also the
easiest to get subtly wrong, in ways that compile, pass tests, and do nothing.

Read [CONTRIBUTING.md](../CONTRIBUTING.md) first for the evidence standard, and
[ARCHITECTURE.md](../ARCHITECTURE.md) §8 for how identification fits together.

---

## 0. Start with the fixture, not the code

Before writing anything, capture what your device actually emits:

```sh
tessera fixture -subject 192.168.1.42 -note "Reolink RLC-810A, firmware 3.1.0"
```

Edit the `expect` block to what Tessera *should* say, drop the file in
`internal/reconcile/testdata/fixtures/`, and run:

```sh
go test ./internal/reconcile/
```

**It should fail.** You now have a failing test that describes the bug exactly,
and a way to know when you have fixed it. Everything below is about making that
test pass.

If you cannot make it fail, the problem is not where you think it is.

---

## 1. Decide what kind of signal you have

Four kinds, in descending order of what they are worth. Pick the highest one
your device actually supports — a weaker signal is not worth adding if a
stronger one is available.

| Signal | What it is | Example in the tree |
|---|---|---|
| **A self-report** | The device states what it is, unprompted or on request | AirPlay `/info`, ESPHome `/events`, an NTLMSSP challenge |
| **A first-party record** | A controller or hypervisor that manages it says what it is | UniFi client list, Proxmox guest config |
| **A protocol tell** | It speaks something only its kind speaks | mDNS `_esphomelib`, lockdownd on 62078 |
| **A weak correlate** | Vendor, hostname, open ports — true in aggregate, wrong individually | OUI vendor, hostname substrings |

The first three become **collectors or probes**. The fourth belongs in the
**inference layer** (`internal/reconcile/inference.go`), which votes across weak
signals and only ever fills gaps.

Getting this wrong is the most common mistake: putting a weak correlate in a
probe gives it a confidence it has not earned, and putting a self-report in
inference throws away most of its value.

---

## 2. Where a probe lives

An active probe is four things, and they are deliberately separate files:

```
internal/collector/active/<name>.go        the probe: talk, parse, return findings
internal/collector/active/<name>_test.go   parse tests, including the refusals
internal/collector/active/emit.go          the confidence constants
internal/collector/active/prober.go        the gate and the emission
```

Look at `proxmoxve.go` for the smallest complete example: 83 lines of code under
a doc comment about half that size again, with the parse split out so it can be
tested without a network. That ratio is normal here and not an accident — see
the note on comments in CONTRIBUTING.md.

**Split the parse from the request.** `probeProxmoxVE` does the HTTP; `parseProxmoxPage`
takes a string. Only the second is testable, and it is where every interesting
decision lives.

### Findings, not observations

A probe returns a small struct of what it learned. It does not emit. Emission
happens in `prober.go`, so that the confidence policy and the gating live in one
readable place rather than scattered through every probe.

---

## 3. Confidence: what the numbers mean

**A confidence is a claim about evidence, not a lever for winning arguments.**
If your value is losing to a worse one, the fix is a source-precedence rule or a
correction to the ordering — never a bigger number.

The bands, and what each is asserting:

| Band | The claim | Examples |
|---|---|---|
| **86–90** | The device stated this about itself, unambiguously | Proxmox login page, NTLM build number, an exact mDNS `model=` |
| **76–85** | A first-party read, or a derived value from a self-report | AirPlay model, controller-reported gear model |
| **62–75** | A vendor's *guess* about the device, or an inference from a stated fact | Controller fingerprint, an Ubuntu release inferred from an OpenSSH version |
| **50–61** | A protocol tell that narrows the field without settling it | mDNS service types, SSDP |
| **30–49** | One weak correlate | TCP behavior, a lone hostname match |

Two rules that decide most placements:

**A device's self-report outranks a vendor's guess about it.** This is why an
exact `model=` at 88 beats a controller fingerprint at 75 — and why a laptop
shows its real model rather than the controller's stale idea of it.

**A reading and an inference are not the same claim.** `sshbanner.go` is the
worked example: a Debian release *stated* in the banner is 80; an Ubuntu release
*inferred* from the OpenSSH version is 62. Same field, same probe, different
strength, because one is read and one is deduced.

### An open port alone never reaches 70

Ports are evidence, not identity: a honeypot opens ports precisely to look like
the services behind them. A verdict that rests only on a port accepting a
connection, with no banner, title, certificate or protocol answer behind it, is
capped at `observation.PortOnlyCap` (65), below the confident band that starts
at 70. Register every class, OS, version or model your probe emits in
`verdictRules` (`collector/active/verdicts.go`) with what it rests on;
`TestProberVerdictAudit` fails on an unregistered verdict and on a port-only one
above the cap.

### Inference is capped by where it runs, not by its numbers

`inference.go` may reach 80 — higher than several probes — and that is safe only
because it **runs solely where an authoritative collector left the attribute
empty**. It fills gaps; it never competes. If you change that, the ceiling has
to come down with it.

---

## 4. The port gate, which has bitten twice

**An identity probe never opens a port the TCP scan did not find.** The scan
only looks at ports in `config.Default().TCPPorts`. So:

> If your probe targets a port that is not in the default list, it will compile,
> pass every test, and **never run**.

This has happened twice in this project — once with Proxmox on 8006, and once
with AirPlay on 7000, where the port was hardcoded to a value Macs do not answer
on. Both were found by looking at a real device, neither by a failing test.

So when you add a probe:

1. Add its port to `TCPPorts` in `internal/config/config.go`.
2. Add it to `gated` in `TestDefaultTCPPortsGateTheIdentityProbes`
   (`internal/config/load_test.go`) with a note saying what it buys. That test
   exists so removing the port fails loudly instead of going quiet.
3. Gate the probe on the port in `prober.go`:

```go
if p.myProbeOn && open[8006] && p.limiter.wait(ctx) == nil {
    p.recordMyProbe(ctx, sink, ipStr)
}
```

A probe may instead be gated on something the device advertised — ESPHome gates
on the `_esphomelib` mDNS service rather than a port, which is stronger because
the device volunteered it.

**A silent probe is indistinguishable from a broken one.** Before concluding a
detection works, confirm the probe ran at all. An empty debug log for a probe's
own category is a finding, not a dead end.

---

## 5. Refusing to answer

The identification code refuses more often than it guesses, and that is the
project's most distinctive property. **A missing value is a gap; a wrong value is
a lie the operator cannot catch** — they have no independent way to check, which
is the whole reason they are running Tessera.

Four worked refusals already in the tree, worth copying the shape of:

**Say "both" when it is both.** Windows build 26100 renders
`11 24H2 / Server 2025`. The client and server ranges genuinely overlap there;
naming one would be a coin flip presented as a finding. (`ntlm.go`)

**Omit the ambiguous entry entirely.** OpenSSH `9.0p1` is absent from the Ubuntu
release table because 22.10 and 23.04 both shipped it. The lookup returns
nothing rather than guessing. (`sshbanner.go`)

**Return nothing for an unmapped input.** An unknown Apple build series yields an
empty version, so a future macOS reads as bare `macOS` rather than as a wrong
number. (`applebuild.go`)

**Do not compute what must be looked up.** tvOS build letters are not arithmetic
the way macOS build letters are — read arithmetically, `23L773` gives "26.11",
which is not a release that exists. So tvOS builds are a lookup table with a
fallback to the major alone. (`applebuild.go`)

**Test your refusals.** A detection PR should assert what your code declines to
answer, not only what it answers. `TestDistroFromSSHBannerRefusals` is the
pattern.

### A trap when writing fixtures by hand

**Pick MAC addresses whose locally-administered bit is clear.** A MAC with that
bit set is treated as randomized, and §6 discards the vendor derived from it —
so any vendor-based rule in your fixture silently never fires, and the test
passes for a reason you did not intend.

`aa:bb:cc:…` has the bit set. `00:00:5e:00:53:xx` is the RFC 7042 documentation
range and does not, which is what the corpus uses. This is not hypothetical: it
had made every device in `demo -full` read as randomized, and one fixture was
passing on half the evidence its own note claimed.

---

## 6. Emitting

In `prober.go`, write a `record<Name>` method. Three things matter:

**Emit the family and the version separately.** `os_guess` holds the name
(`Windows`, `macOS`, `Proxmox VE`); `os_version` holds the bare release
(`26.6`, `13`, `11 24H2 (build 26100)`). They are contested independently.

**Emit both from the same source.** The reconciler attaches a version only when
its own source also stated the winning `os_guess` — so a release derived for one
family can never be printed against another. Emitting a version without the
matching name is wasted work.

**Use the vocabulary for `device_class`.** See `internal/deviceclass`. A test
fails on anything outside it. If what you learned is more specific than a class
— "garage door controller" — that is **model** detail, not a class.

---

## 7. Wiring the on/off switch

A new technique needs a settings toggle, which currently touches six files and
ten insertion points. Follow `ESPHome` through the tree; it is the most recent
example:

| File | What to add |
|---|---|
| `internal/config/config.go` | the `*bool` in `Discovery`, the field in `EffectiveDiscovery`, and the line in `Resolve` |
| `internal/settings/settings.go` | the JSON field in `Editable`, and a line each in apply and extract |
| `internal/app/app.go` | pass it into the prober config |
| `internal/collector/active/prober.go` | the `Config` field, the struct field, and the assignment in `NewProber` |
| `internal/web/assets/app.js` | the checkbox and the save handler |
| `configs/tessera.example.yaml` | document it |

Yes, that is a lot of coordination for one boolean. It is a known cost and a
reasonable thing to want to simplify; if you are only adding a detection, copying
the ESPHome lines is the fastest path through it.

---

## 8. Checklist

- [ ] A fixture that failed before the change and passes after
- [ ] Parse split from the request, so it is testable without a network
- [ ] Tests for what the code **refuses** to answer
- [ ] Confidence justified against the bands in §3 — say why in the comment
- [ ] The verdict is registered in `verdictRules` with its evidence; port-only stays at or below 65
- [ ] Any port the probe needs is in `config.Default()` **and** in the gating test
- [ ] `device_class` is in the vocabulary; specificity went in the model
- [ ] `os_guess` and `os_version` emitted separately, from the same source
- [ ] The comment records what you **measured**, on what device, on what date
- [ ] `go build ./... && node --check internal/web/assets/app.js && go vet ./... && go test ./...`

---

## A note on what this document has not earned

This recipe was written by reading the five probes added in 1.0.1 and the two
ways they went wrong. **No contributor has yet used it to add a detection**, so
it is documentation of a path rather than a tested one. If you follow it and
something here is wrong, missing, or assumes knowledge you do not have, that is
a bug in this file and an issue about it is welcome.
