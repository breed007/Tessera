# Tessera 2.0 — Interface Design

The direction for milestones U1–U8 of [`plan-2.0.md`](plan-2.0.md). A working
mockup is in [`design/mosaic-mockup.html`](design/mosaic-mockup.html); open it in a
browser. It uses synthetic data only.

---

## 1. What the interface is for

Three questions, in the order an operator asks them:

1. **What is on my network, and where?**
2. **How sure is Tessera, and why?**
3. **What changed?**

1.x answers the first with a table, the second not at all on screen, and the third
in an activity feed. 2.0 makes each the job of one view.

---

## 2. What the neighboring categories do, and what to take

Tessera sits between four kinds of product. None of them is the model; each has
one thing worth taking and one thing to avoid. (Summarized from the products'
public documentation and general familiarity, not a structured survey.)

| Category | Examples | Take | Leave |
|---|---|---|---|
| Unauthenticated asset discovery | runZero | Every attribute carries its source; outliers are first-class | A query language as the main way in |
| IPAM / source of truth | NetBox, phpIPAM | Free address space is as visible as used space; prefixes are the spine | Forms-first data entry; empty until someone types |
| IT asset inventory | Lansweeper, Device42, Snipe-IT | A device record that reads as a complete account of one thing | Tab sprawl; lifecycle and procurement fields a homelab never fills |
| Vulnerability management | Tenable, Qualys, Rapid7 InsightVM | Scan exclusions and accepted risk with a reason and an expiry, shown where they take effect | Dashboards of donut charts; scores that look precise and are not |
| Endpoint management inventory | Intune, Jamf, NinjaOne | Hardware and software listed per device, with when it was last reported | Compliance red and green, which implies an enforcement Tessera never does |

**Where Tessera differs from all of them:** they inventory what an agent or a
credential reports. Tessera has neither, by design. So its device record cannot
say "last check-in"; it says **which source saw what, and when**. That difference
is the interface's subject. Evidence is the content, not metadata in a footer.

---

## 3. The concept: the address space as a mosaic

A tessera is a single tile in a mosaic. The main view of a network is its address
space laid out as one: a /24 is a 16 × 16 bed of tiles, one per address, read
left to right and top to bottom like the addresses themselves.

- **Glaze is the device family.** Seven families, not nineteen classes — at tile
  size the eye can hold about that many colors apart.
- **The tile's condition is its state.** A set tile is active; a faded tile has
  not been seen lately; an outlined tile is reserved but empty; bare mortar with a
  pin-prick is free; a cut tile (a diagonal through it) is kept out of probing; a
  chipped corner in cinnabar means sources disagree; a white rim means new.
  Stone, the family not yet identified, carries a dot at its center.
- **Free space is visible.** The empty bed is as legible as the full one, which is
  what an IPAM is for.
- **The network rail shows every subnet as a thumbnail mosaic**, so an operator
  can see at a glance which network is full, which is sparse, and which has
  something unfamiliar in it.

Larger prefixes (/23, /22) show as stacked /24 beds. IPv6 does not fit a grid and
is not part of 2.0 (plan §8).

**As built in U2.** These choices fill in what the paragraphs above leave open:

- **Wider than /22:** the floor shows one /24 bed at a time, with a row of
  every bed and its count above it (a list for more than sixteen). The rail
  thumbnail of such a network draws one cell per bed, darker the fuller it is.
  Networks wider than /16 are not mapped.
- **New** means first seen in the last seven days and not yet marked expected.
  "Not yet marked expected" alone put the rim on nearly every tile of a
  network whose operator has never reviewed it, and a mark on every tile says
  nothing.
- **The chip** means sources disagree about what the device is: its class,
  model or vendor, or its operating system when both sides identify it
  directly. An operating system guessed from an open port, a TCP fingerprint
  or inference does not chip a tile when a stronger source says otherwise, and
  neither does a disagreement about the name. On a real network names
  disagreed on nearly every device, and a chip on every tile says nothing.
  Every open disagreement still shows in the device page, the rail's "Sources
  disagree" count and the list's filter. There is no numeric threshold.
- **Phone width:** tiles stay at the 24 px touch target rather than shrinking,
  so a row of sixteen is wider than the screen. The bed scrolls sideways under
  row labels that stay in place, with a line of text saying so, and moving
  focus scrolls it too. Splitting the /24 into eight columns of thirty-two
  rows was the other choice; it was rejected because it breaks the one fact
  the floor teaches, that a row is sixteen addresses from .x0 to .xF.
- **Decoy:** a bare tile with an outlined edge and a ring at its center, plus
  the cut, since a decoy is always kept out of probing. It is not glazed: a
  honeypot is not a device of any family.
- **Free but kept out:** a no-probe range shows its cut as a line through the
  bare bed, so the exclusion is visible where it takes effect before anything
  is there.
- **Hidden devices** keep their address in use and show as unglazed cut
  tiles named only "hidden device"; their dot sits in the upper-left glaze,
  clear of the cut.
- **The network and broadcast addresses** are empty sockets, without the
  free pin-prick.
- **Keyboard:** the bed is one grid with one tab stop. Arrow keys move across
  it (left and right run on across row ends, as addresses do), Home and End
  go to the row's ends (with Ctrl, the bed's), Page Up and Page Down move four
  rows, and Enter or Space selects. Enter on the selected tile opens the
  device. Each tile is labeled with its address, name, family, state and marks.

---

## 4. Tokens

### Color

Mineral glazes on a cool lime-mortar ground. Cinnabar is reserved for conflicts
and findings and appears nowhere else.

| Token | Light | Dark | Use |
|---|---|---|---|
| Mortar | `#d5d9d3` | `#1b2125` | Page ground; the bed between tiles |
| Bed | `#eef0ec` | `#252c31` | Panels |
| Ink | `#1d2a31` | `#e3e7e2` | Text |
| Lapis | `#2c4985` | `#395ba3` | Network infrastructure |
| Verdigris | `#4b988c` | `#4cb2a1` | Servers, VMs, containers, storage |
| Ochre | `#b78117` | `#cc9931` | Computers, phones, tablets |
| Porphyry | `#753555` | `#93416b` | Media, speakers, displays |
| Olive | `#a8b96c` | `#c1d678` | IoT and VoIP |
| Umber | `#7d6550` | `#97785a` | Printers and cameras |
| Stone | `#666b67` | `#757f83` | Not yet identified (unglazed) |
| Cinnabar | `#b4302a` | `#e0574e` | Conflicts and findings only |

Families are distinguished by more than hue, so they survive color-vision
deficiency. The glazes sit in lightness bands, each at least 1.4:1 from the
next: lapis and porphyry darkest, then umber and stone, then verdigris and
ochre, then olive. Stone also carries a mark of its own, a small dot at its
center (fresh on the full glaze, ink on the faded one, at 3:1 or more either
way), so umber and stone never rest on hue. The other two pairs that share a
band, lapis and porphyry and verdigris and ochre, differ by color only (ΔE 24
or more under normal vision and protanopia, deuteranopia and tritanopia
simulation). A tile not seen lately keeps 55% of its glaze, which holds every
faded pair 10 or more apart in the same simulations; the dashed edge carries
the state. The audit enforces all of this (docs/accessibility-2.0.md). Labels,
the legend and each tile's tooltip name the family in words.

### Type

**Atkinson Hyperlegible Next** (SIL OFL, bundled), one family throughout.
Chosen for legibility of the characters that matter in this product — `0/O`,
`1/l/I`, `5/S`, `8/B` in addresses, MACs and model numbers — and set with
tabular figures everywhere so columns of addresses align. No monospace for
labels; code-like values (MACs, fingerprints) get tabular figures, not a second
typeface.

Scale: 30 / 24 / 19 / 15 / 13, at 1.5 line height for body text.

**One family serves both themes; the weights change, not the face.** Light text
on a dark ground looks heavier and slightly blurred compared with the same weight
in dark ink on a light ground (the glyphs bloom). The face is variable, so dark
mode steps each weight down a little instead of loading a second font:

| Token | Light | Dark |
|---|---|---|
| `--w-body` | 400 | 370 |
| `--w-strong` | 600 | 560 |
| `--w-display` | 800 | 740 |

**No font picker.** Every additional face is another set of files to bundle under
the CSP, and every screen would need checking in each face × each theme × phone
width. What an operator actually adjusts is size and density, so U7 offers those
instead:

- **Text size:** default, large (+2 px across the scale). Tiles do not scale with
  it; the mosaic stays a map.
- **Density:** comfortable (default) or compact (tighter list rows and ledger,
  for large networks).

If a second face is ever offered, it should be the operating system's own UI face
(`system-ui`): zero bytes to bundle, and the one alternative an operator might
reasonably want.

### Shape

Tiles 30 px with 3 px mortar joints, 3 px radius. Panels have no shadow; they sit
on the mortar like a floated bed. Interactive elements use a 6 px radius. One
radius per kind of thing, not one radius for everything.

### Appearance: light, dark and system

Three choices, as the operating system offers them: **Light**, **Dark** and
**System**. System is the default, so a first visit matches the browser's
`prefers-color-scheme` with no setup, and keeps following it if the OS switches
at sunset.

- The choice is stored on the user's account, so it follows them between
  browsers. Before sign-in (login and first-run setup) it is kept in
  `localStorage`, guarded, because storage can be unavailable.
- The theme is applied by a few lines of script in `<head>` before the first
  paint, so a dark-mode user never sees a light flash.
- Each theme is a full set of tokens (§4 table), not an inversion. Dark mode
  lifts the glazes so they hold their contrast against a dark mortar, and lowers
  the weights (above). `color-scheme` is set so form controls and scrollbars
  follow.
- The switch sits in the top bar and in Settings → Appearance. The mockup has
  it.
- Both themes meet WCAG AA contrast for text (4.5:1) and non-text marks (3:1,
  tile edges and state marks against the mortar); U8 checks both.

---

## 5. Layout

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ ▦ Tessera   [ Find a device, address, MAC or vendor ]   Since you last looked │
│                                                        3 appeared, 1 left …   │
├─────────────┬──────────────────────────────────────────┬─────────────────────┤
│ Networks    │ IoT   198.51.100.0/24 on VLAN 50 …       │ 198.51.100.34       │
│ ▦ Home      │       [Mosaic | List | Changes]          │ Robot vacuum        │
│ ▦ IoT   ◀   │  .0   ■ · · · · · · · · · · · · · · ·    │ ■ IoT device        │
│ ▦ Lab       │  .16  · · · · ■ ■ ■ ■ · · · · · · ■ ■    │                     │
│             │  .32  ■ ■ ■ ■ · · · · · · · · · · · ·    │ Why Tessera thinks  │
│ Keeping out │  …                                       │ so                  │
│ Exclusions  │  .192 · · · · · · · ⧄ · · · · · · · ·    │ Kind   …   source   │
│ Accepted    │                                          │ Model  …   source   │
│             │  legend                                  │ History             │
│ How Tessera │                                          │ [Correct a claim]   │
│ sees        │                                          │                     │
└─────────────┴──────────────────────────────────────────┴─────────────────────┘
```

- **Left: the network rail.** Subnets as thumbnail mosaics, then "Keeping out"
  (exclusions, accepted findings) and "How Tessera sees" (sources, coverage,
  corrections). Navigation names say what the operator does, not how the system
  is built.
- **Center: the floor.** The selected network as a mosaic, with list and changes
  as alternate views of the same network. Left-aligned throughout.
- **Right: the ledger.** The selected device. Under 1100 px it moves below the
  floor; at phone width the rail becomes a row of thumbnails and the bed
  scrolls sideways at the 24 px touch target (see "As built in U2" above).
- **The right column** describes the selected address, and for a device it
  shows the device's claims (§6) with a button to the full ledger. Until U5
  and U6 build their screens, the rail also links the 1.x screens (All devices, topology, switch ports,
  findings, observations, activity), with each count beside its link.
- **The top bar carries one sentence of change**, not summary cards. "Since you
  last looked: 3 devices appeared, 1 left, 2 were reclassified", each phrase a
  link into the changes view.

**As built in U4.** These choices fill in what the paragraphs above leave open:

- **"Since you last looked"** is kept on the server for each user, as the
  newest change the user was shown. It moves when the user opens the changes
  view, not when a page loads, so the sentence follows them between browsers.
  A user who has never opened it sees the last seven days, and the sentence
  says so. An API token has no last look and gets the same seven days.
- **A late report still counts as new.** When a collector's trouble ends and
  the devices it stopped reporting are still gone, Tessera reports them then,
  dated when each was last seen. The changes view counts what was recorded
  since the last look, so those departures show even though their dates are
  older.
- **Devices reported gone together are one item.** "47 devices left
  together" with the devices behind a disclosure, and one phrase in the
  sentence, rather than 47 departures. The collector's collapse and its
  acceptance appear once each under the collectors.
- **The sentence** names at most three kinds of change, then counts the rest
  ("and 4 other changes"). With nothing new it says so in gray text, with no
  links.
- **The changes view** is a screen of its own under Devices in the rail, not a
  third view of one network: the sentence is about every network, and a
  change such as a collector warning belongs to none. Its periods are since
  the last look, 24 hours, 7 days and 30 days. Showing a period that reaches
  back to the last look marks it seen; a shorter one does not.
- **Groups**, in order: appeared, went offline, came back, changes to what a
  device is (kind, model, operating system, name), moved to another address,
  sources disagreeing, new findings, collectors, and what Tessera keeps out
  (exclusions added, removed, approved or expired, and decoys). Each heading
  is its count in a sentence; each device opens its ledger.
- **Hidden devices** leave no trace for a viewer: no item, no count, no
  exclusion that names them, and no movement in the cursor the view marks
  seen.

---

## 6. The device ledger

The ledger is the evidence-first device page. It opens with the operator's name
for the device and its model, then a table of claims:

| Claim | Value | Why |
|---|---|---|
| Kind | NAS | The device announced its own model over mDNS (confidence bar) |
| Model | DS920+ | Self-reported, confirmed by the controller |
| Identity | 00:00:5e:00:53:12 | Hardware address from the controller and ARP; same device since August |

Every claim has a "why" line in plain language, generated from the provenance 1.1
already records. Conflicts are stated as a sentence at the top ("Two sources
disagree: …"), not as a badge. A device Tessera cannot identify says so and says
what it has — it does not guess, and the empty state invites the operator to name
it.

Actions use verbs that match their results: **Correct a claim**, **Rename**,
**Keep out**. "Keep out" opens the exclusion choices from E2 with the reach
explained in one line each.

**As built in U3.** These choices fill in what the paragraphs above leave open:

- **Two places, one renderer.** The floor's right column shows the claims
  for the selected device; Enter on the selected tile, or "Open the full
  ledger", opens the device dialog with everything: the claims, the actions,
  what it listens on, its history, availability, and under "More" the raw
  record, merge and split, the icon and Forget. Every other screen that opens
  a device opens the dialog.
- **The claims, in order:** kind, model, maker, operating system, firmware
  (only when a source reported one), identity, name, then the current
  address. The dialog adds the earlier addresses. Each row has the value,
  the "why" line, a confidence meter with its level in words (kind, model
  and operating system only), the rules behind an inferred answer, other
  answers sources gave, and a disclosure listing every source with what it
  said, how often, how sure and when.
- **Confidence:** the reconciler keeps one figure per device, decayed with
  age, and it belongs to whichever of kind and operating system it scored
  first (a stated kind, then a stated OS, then an inferred kind, then an
  inferred OS). That claim shows it; any other shows the highest confidence a
  source stated for its value. An inferred answer whose own figure is not kept
  says "No confidence figure for this inference" rather than borrowing
  another claim's. A figure that has decayed to nothing says the evidence is
  old. A value the operator set reads "Set by you".
- **Correct a claim and Rename** send only the fields the operator changed.
  Emptying a field hands it back: the operator's own answers for it on this
  device, including a settled disagreement, are retracted (`clear` on the
  annotate call), and the sources' winner shows again. That covers answers
  recorded while the device had another key: an address it was known by, an
  identifier it published before it had a MAC, or a host merged into it. An
  answer set on an identifier several devices share is folded into each of
  them, so clearing it from one clears it for all, and the ledger says so. The
  reply counts the rows removed; with none, the ledger says there was nothing
  to hand back instead of claiming it did. A settled OS disagreement can be
  cleared the same way (`os_guess`). Recording an empty value instead would
  pin "unknown" over every source.
- **Disagreements** are a sentence each ("According to the controller, its
  model is ..."), disagreements about what the device is first. An operator
  can settle one in place by keeping either answer; a settled one leaves the
  ledger as it leaves the conflicts list. The row says "Disputed" in words.
- **Not yet identified:** with no kind and no model the heading says so, the
  claims section is called "What Tessera has", and the first action is
  "Name this device".
- **Keep out** excludes the device's hardware address, which follows it to
  any address, or its address when Tessera has no hardware address. When the
  only hardware address is randomized, both are offered, and neither is
  described as following the device.
- **Results of an action** stay on screen after the ledger redraws and are
  announced through a live region outside the redrawn part. After Forget,
  focus goes to the screen's heading.
- **Rescan** for a device an exclusion keeps out of probing is marked
  unavailable, with the reason beside it, and still says why when pressed.
  The server refuses it too (E2).

---

## 7. Screens per milestone

| Milestone | Screens |
|---|---|
| U1 | Tokens for both themes, type and weight tokens, the appearance switch, icons, the new mark; a component sheet (tile states, buttons, claim rows, timeline) in both themes |
| U2 | Shell, network rail, mosaic floor, list view |
| U3 | Device ledger |
| U4 | Changes view and the top-bar sentence |
| U5 | Exclusions and accepted findings: list, create, expire, and the "kept out" marks wherever an exclusion takes effect |
| U6 | Sources and coverage (dead probes, what the install cannot see, collector health); corrections |
| U7 | Settings (including appearance, text size and density), users, API tokens, backup and restore, first-run setup |
| U8 | Keyboard paths through every screen, focus order, screen-reader names for tiles, phone width, both themes, color-vision check |

**As built in U5.** These choices fill in what the table leaves open:

- **One set of words.** Every screen names a reach the same way: "Kept out
  of probing", "Kept out of alerts" and "Hidden", lower case in the middle
  of a sentence. A device row's mark folds its exclusions into one phrase
  ("Kept out of probing and alerts"). The words live in `keepout.js`, and a
  test holds the mosaic and the changes view to them.
- **The exclusions screen** is under Keeping out in the rail, for every
  signed-in user; only operators and admins see its buttons. It lists
  suggestions waiting for an answer first, then what is in effect, then
  what has ended. Each exclusion says what it does in one line, its reason,
  which devices it applies to now (a suggestion: would apply to), where it
  came from and when it ends. Search takes an address and finds the ranges
  that cover it, so a "See the exclusions" link from a tile lands on the
  right rows.
- **Ending and removing are different.** "End now" sets the expiry to now:
  the exclusion stays listed as ended and can be renewed from Edit.
  "Remove" deletes it. Removing or dismissing a suggestion also tells
  Tessera not to suggest that address again. A suggestion takes a new
  reason but no expiry, because the decoy heuristic manages its own.
  The controller's exclusions have no buttons; they change on the
  controller.
- **A viewer** is shown no exclusion that names a hidden device, by its
  reach, its target or the addresses it covers, and a range's count of
  devices leaves hidden ones out.
- **Accepted findings** have their own screen beside exclusions. The
  security page accepts a finding with a required reason and an optional
  end. An acceptance whose port has closed stays listed, because it applies
  again if the port reopens. Settings no longer lists exclusions; it points
  to the screen.

**As built in U6.** These choices fill in what the table leaves open:

- **Three screens under How Tessera sees:** Sources, Coverage and
  Corrections, for every signed-in user. None of them has a write control.
  The words live in `sees.js`; a source named in a sentence reads as it does
  in the changes view, and an override reads the same in the ledger.
- **Sources** lists every collector the install runs, health-tracked or
  not, with its state in words (working, read in part, cannot be read,
  reporting far fewer devices than usual, keeps failing and recovering,
  learning its usual size). Each says what it reads, the server's own
  sentence about it, when it was last read, the last good read when it is
  failing, and its counts over the last two days in one sentence. A source
  in trouble says what to do; only an administrator gets the link into
  Settings. Any source holding devices back from being reported offline is
  explained at the top, first, with a link to the changes view. Health is
  marked by words, weight and a rule at the left, never by cinnabar.
- **Coverage** puts what the install cannot see first, each with what would
  change it, then the rules that fired (a table, most devices first), then
  the rules and identity probes that never fired, grouped by what they read.
  A group that cannot fire on this install (the sweep is off, capture is
  off) says so; otherwise it says no device has matched yet, which is fine.
- **Corrections** lists each device where Tessera would conclude otherwise,
  each opening its ledger, with the "Report this" downloads and one note:
  the files are built and redacted here, nothing is sent anywhere, and the
  operator should read both before posting. Then the rules ranked by how
  often they are overridden, as the server ranks them.
- **A viewer** is shown no hidden device on any of the three, and among
  what the install cannot see, no exclusion that names one; the count of
  single devices excluded from probing leaves them out. Rule counts and a
  collector's device counts are totals and include hidden devices. Hiding
  a device removes only its own corrections from the list.
- **Raw collector errors** name the configuration: a lease file's path, a
  server's address. Every collector error has the credentials in any URL
  removed before it is stored, logged or shown (`internal/redact`), and
  operators and admins see the rest under "What the source said". A viewer
  sees the state and the plain sentences only, on this screen and in the
  API (coverage, status, events and the changes summary). Corrections speak
  to an operator as "you" and to a viewer of "the operator".

**As built in U7.** These choices fill in what the table leaves open:

- **Settings is one screen with a list of sections**, grouped by what
  people change: Appearance, Your account, Scanning, Sources,
  Notifications, Users, API tokens, Backup and restore, Server, Device
  icons and About. Every signed-in user reaches Settings from the rail;
  operators and viewers see Appearance, Your account (their password) and
  About. The words live in `settings.js`.
- **Each section saves on its own**, and says that the change takes
  effect when Tessera restarts; a banner offers the restart. Appearance
  applies at once and needs no save.
- **Credentials are write-only.** A stored one reads "Set" with Replace and
  Clear, and is never sent back. A connection test with a blank field
  uses the saved one.
- **Scan ranges** are checked as they are typed and again on save: a range
  the sweep cannot use (not IPv4, host bits set, wider than a /16, more
  than 65,536 addresses in all) is refused with what to write instead,
  and a newly added range wider than a /22 takes a second yes, as a wide
  exclusion does. One sentence under the box says what the sweep will do.
- **Users** shows what each role can see and do beside the choice. The
  only administrator has no Remove or Change role, and nobody can remove
  their own account; the server refuses both regardless.
- **An API token** can end after 7, 30, 90 or 365 days. It is shown once,
  above the list, with Copy and Done; leaving the section drops it. An
  expired token stays listed until revoked.
- **Restore** names what it replaces, that Tessera restarts and checks the
  file as it starts, and where the replaced data is kept, before anything
  is sent.
- **First-run setup** asks for the one-time token by default, then opens a
  guided start: tick or type the networks to scan (none is ticked for
  you), links into Sources, and a restart. Skipping leaves the sweep off.

---

## 8. Rules for the interface

- One bold thing per screen: the mosaic, or the device's name. Everything around
  it is quiet.
- No summary cards, donut charts or gauges. A number appears in a sentence or a
  column, next to what it counts.
- No all-caps labels, no labels above content that restate it, no `→` on links.
- Sentence case everywhere. Buttons say what happens; the confirmation uses the
  same verb.
- Errors say what happened and what to do. Empty states invite the next action.
- Motion only in answer to an action (a ledger opening, a tile being selected),
  and none with reduced motion set.
- The shipped UI loads nothing from other origins; fonts and icons are bundled
  (the CSP forbids anything else).
