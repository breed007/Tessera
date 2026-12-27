# Tessera 2.0 — Accessibility audit (U8)

What milestone U8 checked across the interface, what it fixed, how to run the
audit again, and what it does not cover. The design rules it checks against
are in [`design-2.0.md`](design-2.0.md) §4, §5 and §8.

The bar is WCAG 2.2 AA, plus two things the milestone asked for beyond it:
44 px touch targets at phone width (AAA 2.5.5) and keyboard behavior that
matches the design's own description (one tab stop for the mosaic, Escape
closes, focus comes back).

---

## How to run it

The audit drives headless Chrome over the DevTools protocol. It needs Node 22
and Chrome, and nothing from npm.

```sh
# 1. A throwaway server with synthetic data, on 127.0.0.1 only. -trouble
#    adds a fake controller so a source shows a warning.
tools/a11y/sandbox.sh -trouble /tmp/tessera-a11y

# 2. The audit: every screen, as an administrator and as a viewer.
node tools/a11y/audit.mjs \
  --admin-jar /tmp/tessera-a11y/admin.jar \
  --viewer-jar /tmp/tessera-a11y/viewer.jar

# 3. Stop the server, and the fake controller, with the PIDs the sandbox
#    printed.
```

`sandbox.sh` writes a config with every collector, the sweep, alerts and
webhooks off, into a new database, so no stored setting can turn them back on.
It seeds the devices from `tessera demo -full` (documentation MACs, private
addresses, invented names), creates an administrator and a viewer, two
exclusions, an accepted finding and a few changes. Run it against an empty
directory; it refuses to reuse one, or a port something already answers on.

With `-trouble` it also starts `tools/a11y/fakecontroller` on the next port
and turns on the UniFi collector against it, so the audit covers a source in
trouble: the sources screen's warning, its link and the source's own state,
and the matching entry on the coverage screen. The fake controller answers
the poller's reads with synthetic data whose honeypot list cannot be read,
and makes no requests of its own. Every other collector stays off, and the
device list download stays off. Use `-trouble` for every full audit.

The audit exits 0 when it finds nothing and 1 otherwise, prints each finding
with the screen and the configurations it appeared in, and writes the full
report, including the color-vision table, to `a11y-report.json` in `--out`
(default: the system temporary directory). `--quick` runs two configurations
instead of eleven; `--base` points it at another address; `--chrome` at
another browser binary. A full run takes about four minutes.

Point it only at a sandbox. It opens forms, measures tiles from screenshots
and copies text from the page into its report, so a run against a real
network's data puts that data in a file.

The color math the audit relies on has unit tests in
`internal/web/jstest/a11y-checks.test.mjs`, which CI runs with the other UI
tests.

---

## What it checks

Each screen is visited in each of these configurations, as an administrator
and as a viewer:

| Configuration | Width | Theme | Also |
|---|---|---|---|
| Desktop | 1440 | light, dark (System), dark (chosen over a light OS) | |
| Phone | 390, 320 | light, dark | touch emulation, 44 px targets |
| 200% zoom | 720 | light | |
| Large text and compact density | 1440, 390, 320 | light, dark | |
| Reduced motion | 1440 | light | |

The screens: the mosaic and the list, a selected address, the device dialog,
the search, changes (two periods), exclusions and the add form, accepted
findings, sources, coverage, corrections, every 1.x screen still in the rail,
the component sheet, the guided start, all eleven Settings sections, the user
and token forms, sign-in, first-run setup, every screen with the API failing,
and the changes and exclusions screens with nothing in them.

On every visit, from the rendered page:

- **Names and roles.** Every control, image, meter and dialog has an
  accessible name; a field named only by its placeholder or a tooltip fails.
  ARIA roles are real roles with the states they require; ids that ARIA
  attributes point to exist; no id is used twice; nothing hidden from screen
  readers can take focus; no positive `tabindex`.
- **Structure.** One `main`, all content inside a landmark, one `h1`, no
  heading level skipped, tables with header cells.
- **Contrast, measured.** The color of every run of text against the
  composited background behind it (4.5:1, or 3:1 for large text), placeholders
  included; the edge of every text field and select against its surroundings
  (3:1).
- **Layout.** No horizontal page scroll (a table or the mosaic scrolling
  inside its own box is allowed); no two runs of text drawn over each other.
- **Touch targets** at phone width: 44 by 44 px, except words acting as links
  inside a sentence, which WCAG exempts, and the tiles (below).
- **Hover-only information**: a `title` that says something the element does
  not; anything with a pointer cursor that the keyboard cannot reach.
- **Motion**, with reduced motion set: no animation or transition running.

Then, once per run:

- **Tab walks** through every screen in five configurations (1440 light and
  dark, 390 light, 320 dark with large text, and 200% zoom), measuring the
  focus ring at each stop (2 px, 3:1 against what it is drawn on), whether the
  focused element is covered, and whether focus stops moving (a trap).
- **Keyboard paths**: the skip link is the first stop and lands in `main`
  without leaving the screen it was used on; the
  mosaic has one tab stop, arrows and Ctrl+Home move through it, Enter selects
  and opens; the device dialog keeps Tab and Shift+Tab inside, Escape closes
  it and focus returns to the tile; the search opens on Ctrl+K, keeps focus
  and returns it; the export menu and the exclusion form open from the
  keyboard and close on Escape; a Settings section link moves focus to its
  heading; the live regions exist.
- **Tile labels**: on every network, each tile's label names its state, and a
  cut, chipped, new or glazed tile says so in words; the tooltip of every
  device in use has a line naming its family, whether or not it has a name.
- **Tiles in pixels**: every legend tile, every kind of tile on the floor, and
  a probe row with every family not seen lately, every family reserved, and
  stone with the cut, are
  screenshotted at 4x in both themes. A tile's edge must reach 3:1 against the
  mortar beside it, and each mark (the chip, the cut, the rim, the decoy ring,
  the pin-prick, stone's dot) must hold a 3:1 boundary of its own.
- **Color vision**: the measured glaze of each family, full and faded, under
  normal vision and simulated protanopia, deuteranopia and tritanopia
  (Machado, Oliveira and Fernandes, 2009), compared pair by pair in both
  themes. Every pair must differ by a CIE76 ΔE of at least 10; full glazes
  must also differ by a lightness ratio of at least 1.4:1. A pair with stone
  may fall short only where stone's dot was measured at 3:1 on that state of
  the tile, and the dot must also measure 3:1 on a reserved stone tile. The two pairs that share a lightness band by design are listed in
  `AWAITING_CUE` in `audit.mjs` and reported as open rather than failed (see
  Decisions); they still fail below ΔE 10, and an entry fails as stale once
  its pair passes on lightness.
- **Theme on first paint**: five real page loads (System with a dark OS, dark
  chosen over a light OS, light chosen over a dark OS, signed in with a dark
  OS, and an account set to dark in a browser with nothing saved under a
  light OS) read the page color in the first animation frame, before anything
  is drawn, and compare it with the settled page. The last one sets the
  sandbox admin's preference and puts it back afterward.

---

## What it found and what changed

The first two-configuration run, before any fix, reported about 1,700
findings after folding repeats of one element on one screen together; most
were touch targets, and some came from early mistakes in the audit itself,
fixed as it was built. By kind:

| Kind | What was wrong | What changed |
|---|---|---|
| Keyboard | No skip link. | A skip link is the first stop on every screen; `main` takes focus from it. |
| Keyboard | The sign-in and setup cards left the whole app behind them in the tab order. | Everything behind the card is `inert` while it is up. |
| Keyboard | The search was a bare field: no dialog, Tab left it, results were not announced. | A modal dialog holding a combobox over a listbox; arrows move the active option; Tab stays; the number of matches is announced. |
| Keyboard | Escape did not close the export menu or any inline form. | Escape closes the export menu onto its summary, and an inline form (exclusion, acceptance, user, role, password, token) through its Cancel, which returns focus to the button that opened it. Inside the device dialog it backs out of the form first. |
| Keyboard | Six 1.x places opened a device only on a mouse click: the All devices table rows, the device cards, the activity feed, the switch ports, the topology nodes and the unplaced devices. | The device's name (or the port) is a button. |
| Names | Sign-in labels were not tied to their fields; seven search boxes and selects were named only by a placeholder or a tooltip; row checkboxes, the select-all box and its column had no name; the topology zoom and expand buttons were named "+", "−" or nothing. | Every one is named; the expand buttons also say whether they are expanded. |
| Names | The trend sparklines and the topology map were unnamed graphics; the component sheet's legend tiles were unnamed images. | Each sparkline says its start, end, low, high and number of readings; the map is a named group; the legend tiles are hidden beside the words that name them. |
| Structure | Sign-in had no `h1`; accepted findings went from `h1` to `h3`. | Fixed. Filter chips and the online filter are pressed-state buttons in a named group; decorative glyphs are hidden. |
| Contrast | Placeholders measured 3.2:1; the observation source column 4.0:1 (light) and 3.7:1 (dark); switch-port counts and empty ports were faded under AA. | Placeholders and those columns use the secondary ink; an empty port has a dashed edge instead of transparency. |
| Contrast | The 1.x search boxes, filters and selects, the annotate, merge and precedence forms, the search and the sign-in fields had edges in the hairline color, under 3:1. | They use the control-edge token. |
| Contrast | The focus ring inside a pressed segmented button was ink on ink, 1:1. | The ring turns to the bed color there. |
| Contrast | A new tile's fired edge measured 2.2 to 2.4:1 in the light theme: the edge shadow was painted over the white rim instead of the glaze. | The edge is a border, painted over the glaze. |
| Hover only | Tooltips carried the reason a device is kept out, the earlier-address count, what each device-card button does, a port's speed and VLAN, and notes about saved views. | Each is in the text: in a visually hidden phrase where the visible words already say enough, printed in the cell for ports, or in the button's words. |
| Touch | Most controls were 28 to 38 px tall at phone width; checkboxes were 13 px. | At phone width, and wherever the pointer is coarse, controls are at least 44 px each way, and checkboxes sit in 44 px labels. |
| Pointer | Claim rows in the ledger showed the 1.x clickable-row cursor and hover. | Removed. |
| Color | On the floor, families were told apart by hue alone. Under simulation the closest pairs fell to ΔE 6.5 (dark, deuteranopia, media and not yet identified) with lightness ratios near 1:1. | The glazes were re-stepped into four lightness bands (below); every pair now differs by ΔE 10 or more in every simulation, and every pair in different bands by 1.4:1 or more in lightness. The tooltip always names the family. |
| Theme | An account set to dark, opened in a browser that had never seen it, painted the light page first: the account's choice arrived only with `/api/me`. (Found by reading the code; the audit case was added with the fix.) | The server puts the account's saved choice in a `tessera_prefs` cookie on the page response, and `appearance.js` reads it before the first paint. No inline script, so the CSP is unchanged. |
| Color | After the re-step, umber and stone still shared a band, and faded tiles ("not seen lately", 42% of the glaze) fell to ΔE 6.1 for umber and stone under normal vision and 4.9 under deuteranopia in the light theme (QA's measurements). | Stone carries a dot at its center, fresh on the full glaze and ink on the faded one. A faded tile keeps 55% of its glaze, which holds every faded pair without stone 10 or more apart in every simulation; the dashed edge still carries the state. |
| Theme | After sign-out, the sign-in page kept the last user's theme, text size and density from the browser's storage. | Sign-out clears them, so the sign-in page is in the defaults (System). |

Nothing was found for overflow at 390, 320 or 200% zoom, overlapping text
with large text or compact density, motion with reduced motion set, or focus
traps, including the tab walks at 320 and at 200% zoom. All five theme loads
paint the chosen theme in the first frame.

The final run reports no findings: 709 screen audits, 10,015 tab stops, 795
keyboard and tile-label checks, 48 tiles in pixels and five theme loads. It
lists the three in-band glaze pairs, in each theme, as open.

---

## Decisions

**Tiles stay at 24 px on a phone.** The design holds a row to sixteen
addresses (§3, as built in U2), and a 44 px tile would make a row 750 px
wide. Tiles meet the AA minimum (2.5.8), the audit checks them against it,
and the list view is the full-size alternative with every tile's words.

**Families are carried by lightness in four bands, plus a dot on stone.**
States are carried by shape (dashes, cut, chip, rim, ring), held to 3:1
without color. Families were carried only by hue. Seven glazes cannot each
sit 1.4:1 from every other: that takes a 7.5:1 span from darkest to lightest,
and both ends then fail the tile edge, the faded fill or the marks against
the mortar (a search over every ordering found no seven-step palette inside
those limits, and six steps forced near-black or near-white glazes). Four
bands fit, with every glaze close to its old color:

| Band | Light | Dark |
|---|---|---|
| Darkest | lapis, porphyry | lapis, porphyry |
| | umber, stone | umber, stone |
| | verdigris, ochre | verdigris, ochre |
| Lightest | olive | olive |

Each band is at least 1.4:1 from the next in every simulation. Stone, the
family not yet identified, carries a dot at its center, which fits an
unglazed tile and clears every other mark: the chip is in the upper right,
the new rim on the inner edge, and on a cut stone tile (a hidden device) the dot moves to the upper-left glaze,
off the cut. A reserved stone tile has no fill, and its outline alone sat
about ΔE 8 from umber and porphyry under protanopia and deuteranopia, so it
carries the dot as well, in ink on the mortar (2.0.1). That settles umber and
stone. Lapis and porphyry, and verdigris
and ochre, still share a band and differ by color alone, by ΔE 24 or more in
every simulation; the user chose not to mark them. The words are always there
(each tile's label and tooltip, the selection, the list's kind column and
family filter, the legend).

**The faded state keeps 55% of its glaze.** At 42%, faded glazes crowded
together under simulation. 55% is the smallest share that holds every faded
pair without stone at ΔE 10 with margin (51% to 53% pass by less than the
browser's rounding). A faded glaze is still at least ΔE 16 from its full
color, and the dashed edge, which is what the design relies on, is
unchanged.

**The topology map scales to fit.** Its nodes shrink with the map on a
phone; zooming in enlarges them, and every device on it is in All devices at
full size. The audit does not hold the map's nodes to 44 px.

---

## What it does not cover

- **No screen reader was run.** The names, roles, live regions and focus
  order are checked from the page; how VoiceOver, NVDA or TalkBack read them
  has not been heard.
- **One engine.** Chrome only; Safari and Firefox were not run.
- **Accessible names are approximated** from the parts of the accname
  algorithm the interface uses. A name that only a browser's full algorithm
  would compute differently could be missed.
- **Contrast is skipped where no single color sits behind the text** (a
  gradient or an image) and for native checkboxes and radio buttons, which the
  browser draws. Hover colors are not measured.
- **Forced colors** (Windows high contrast) were not checked.
- **The audit's own data** is synthetic. A real network with long names,
  hundreds of devices or wide ranges may lay out differently; the layout
  checks are worth running against such a sandbox when one exists.
