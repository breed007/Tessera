# Third-party notices

Tessera itself is MIT licensed — see [LICENSE](LICENSE).

This file covers material Tessera **redistributes**: data files compiled into
the binary via `go:embed`, and the Go modules it builds against.

---

## Bundled data files

### `internal/collector/passive/data/apple_models.json`

- **Contents:** 1,239 Apple model identifiers and board IDs → marketing names
  (`Mac16,7` → "MacBook Pro (16-inch, M4 Pro, Nov 2024)").
- **Source:** AppleDB — <https://appledb.dev> (`api.appledb.dev/device/main.json`)
- **Upstream project:** <https://github.com/littlebyteorg/appledb>
- **License:** MIT, Copyright (c) 2022 emiyl —
  <https://raw.githubusercontent.com/littlebyteorg/appledb/main/LICENSE>. The
  AppleDB README states that its data is provided under the same license.
  AppleDB credits parts of its data to other projects; see its README.
- **Used by:** `internal/collector/passive/apple_models.go`
- **Optional:** deleting the file needs no code change; Apple devices are then
  named from other evidence (`data/README.md`).

The license text, as it applies to that file:

```
MIT License

Copyright (c) 2022 emiyl

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## UniFi data: not redistributed

Tessera ships no Ubiquiti data. Through 1.x it bundled three UniFi lookup
tables (client fingerprint names, model names and port counts) whose terms did
not allow redistribution; 2.0 removes them from the repository and the binary.

UniFi names and port counts now come from the operator's own controller: a
device's display name, short name or model code, the length of its port table,
and a client's fingerprint name as the controller reports it.

An operator can also opt in to **downloading Ubiquiti's public device list**
(`unifi.device_list`, or Settings → Sources → UniFi controller; off by
default). Tessera then fetches <https://static.ui.com/fingerprint/ui/public.json>
to its own data directory, at most once a week, and uses it for product names
and port counts. That copy is downloaded by the operator's installation, for
that installation; it is not part of Tessera and is not redistributed, and its
use is subject to Ubiquiti's terms. Turning the option off removes the copy.

---

## Naming tables (2.0 E5)

Two small tables in `internal/naming` decide how vendor and model names are
shown. Both are written for Tessera, as Go source, and are covered by
Tessera's MIT license; neither copies a third-party data file. Their sources:

### Legal-form suffixes (`legalSuffix` in `internal/naming/naming.go`)

- **Contents:** 33 standard legal-form words and abbreviations (`Inc`,
  `GmbH`, `Ltd`, `Pte`, `B.V.` and similar) removed from the end of a vendor
  name. These are facts about how companies are named, not a creative work.
- **Source:** taken from the ISO 20275 Entity Legal Forms (ELF) code list, as
  published by GLEIF —
  <https://www.gleif.org/en/about-lei/code-lists/iso-20275-entity-legal-forms-code-list>
  (version 1.6, 2026-02-19, checked 2026-12-10), from its abbreviation
  columns. A few are parts of a longer abbreviation the list gives (`Pte` from
  `Pte. Ltd.`, `Pty` from `Pty Ltd`); the table strips such forms one word at
  a time.
- **License note:** the ELF code-list page states no license. GLEIF's CC0 1.0
  statement covers its LEI and reference data, and is not claimed here for the
  code list. Tessera redistributes no part of the list beyond these
  abbreviations; the table itself is Tessera's (MIT).

### Component makers (`componentMakers` in `internal/naming/components.go`)

- **Contents:** 23 company names whose products are chips or radio modules
  built into other makers' devices (Wi-Fi, Bluetooth and cellular). A company
  that also sells finished devices under its own name, or whose name is an
  ordinary word or another company's, is left out.
- **Source:** each company's own published description of what it sells, at
  the website named beside its entry in the source. The table records which
  companies are included, not any text from those sites.
- **License:** Tessera's own (MIT).

## OUI table (`table` in `internal/oui/bundled.go`)

- **Contents:** 39 MAC address prefixes (OUIs) mapped to the name of the
  company each is assigned to, under 14 vendor names common on home and lab
  networks. It gives a device a vendor name when no other source offers one.
- **Source:** written by hand for Tessera, as Go source, from assignments
  listed in the IEEE Registration Authority's public MA-L registry
  (<https://regauth.standards.ieee.org/>). The table records only which
  prefix belongs to which company; Tessera ships no IEEE or third-party file.
- **License:** Tessera's own (MIT).

## Typeface

### `internal/web/assets/fonts/atkinson-hyperlegible-next-wght.woff2`

- **Contents:** Atkinson Hyperlegible Next, upright, variable weight axis
  200–800, WOFF2. Font version 2.001. The italic is not bundled.
- **Source:** <https://github.com/googlefonts/atkinson-hyperlegible-next>, file
  `fonts/webfonts/AtkinsonHyperlegibleNext[wght].woff2` at commit
  `7925f50f649b3813257faf2f4c0b381011f434f1` (the commit the Google Fonts
  catalog builds from, per `ofl/atkinsonhyperlegiblenext/METADATA.pb` in
  <https://github.com/google/fonts>). Bundled unmodified; SHA-256
  `abde1ad5cf78b9ac575ef90d991f2e9101eb0b3b6668bde9a00e2e1e27d99afd`.
- **Copyright:** 2020–2024 The Atkinson Hyperlegible Next Project Authors.
  Designed for the Braille Institute.
- **License:** SIL Open Font License 1.1. The full text, as shipped upstream at
  the same commit, is in `internal/web/assets/fonts/OFL.txt`.
- **Used by:** `internal/web/assets/tokens.css`.

## Interface icons

The interface icons in `internal/web/assets/icons.js` and the mark are drawn for
Tessera and are covered by Tessera's own license.

## Device icons

Icons served by the web UI are original SVGs, or drawn from Simple Icons
(<https://simpleicons.org>), which is released under **CC0 1.0 Universal**
(public domain dedication).

Tessera bundles no vendor product photography and no copyrighted device imagery.
Operator-uploaded custom icons are the operator's own material and are stored
outside the repository.

---

## Go module dependencies

Fetched at build time rather than vendored — not redistributed in source form,
but statically linked into the released binaries. Each is used under its own
license; see each project for the authoritative text.

### Direct

| Module | Purpose |
|---|---|
| `github.com/gopacket/gopacket` | packet decoding for the passive sensor (`-tags pcap` builds only) |
| `golang.org/x/crypto` | password hashing for local accounts |
| `golang.org/x/net` | DNS message encoding for the active mDNS querier |
| `golang.org/x/text` | Unicode normalization (NFC) of user names |
| `golang.org/x/term` | terminal handling in the CLI |
| `gopkg.in/yaml.v3` | configuration file parsing |
| `howett.net/plist` | Apple property-list parsing (AirPlay `/info`) |
| `modernc.org/sqlite` | pure-Go SQLite driver — the reason the binary is CGO-free |
| `rsc.io/qr` | draws the QR code for setting up two-step sign-in, on the server (BSD 3-Clause, Copyright 2009 The Go Authors) |

### Indirect

`github.com/dustin/go-humanize`, `github.com/google/uuid`,
`github.com/mattn/go-isatty`, `github.com/ncruces/go-strftime`,
`github.com/remyoudompheng/bigfft`, `golang.org/x/sys`, `modernc.org/libc`,
`modernc.org/mathutil`, `modernc.org/memory`.

Run `go list -m -json all` for exact versions, or read `go.mod` / `go.sum`.

---

## Protocol references

The identification probes implement publicly documented protocols. No
proprietary specification is reproduced here; these are cited so a reader can
check the implementation against the source of truth.

- **NTLM / NTLMSSP** — [MS-NLMP], Microsoft Open Specifications.
- **SMB2** — [MS-SMB2], Microsoft Open Specifications.
- **RDP / CredSSP** — [MS-RDPBCGR], [MS-CSSP], Microsoft Open Specifications.
- **SPNEGO** — RFC 4178.
- **mDNS / DNS-SD** — RFC 6762, RFC 6763.
- **SSDP / UPnP** — UPnP Device Architecture.
- **DHCP** — RFC 2131, RFC 2132 (options 55 and 60).
- **SNMP** — RFC 1157, RFC 3411.
- **Server-Sent Events** — WHATWG HTML Living Standard (ESPHome `/events`).
