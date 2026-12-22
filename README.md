# Tessera

**Discovery-first IPAM for home labs and small networks.**

A *tessera* is one of the small tiles a mosaic is built from. Tessera the daemon
assembles a full picture of your **address space** — who holds which IP, on which
subnet/VLAN, on what device — out of thousands of small observed pieces, and
**discovers the records itself** instead of asking a human to type them in.

Traditional IPAM is a database a human seeds and curates. Tessera is a
**continuously reconciled view of what is actually on the wire**, assembled from
passive and active signals, that a human then *annotates and corrects*.

- **Open source, self-hosted, single static binary** (pure-Go SQLite, no cgo).
- **Read-only toward the network.** Tessera observes and probes; it never writes
  to switches, controllers, DHCP, or any device.
- **No phone-home, no telemetry.** Observation data never leaves the host except
  for explicitly configured, opt-in external lookups (Fingerbank — off by default).

## What it looks like

The inventory after a sweep — what was found, what is new, and what still needs
a human's eye. Nothing is typed in; every row was discovered.

![Tessera dashboard](docs/screenshots/dashboard.png)

Switch topology, reconstructed from the controller's port↔MAC mapping, and the
patch-panel view of the same data:

![Network topology](docs/screenshots/topology.png)
![Switch ports](docs/screenshots/ports.png)

And the part that makes the rest trustworthy — the raw observation log every
conclusion is folded from, filterable by source, subject and attribute:

![Observation log](docs/screenshots/observations.png)

> These are captured from `tessera demo -full`, which seeds an invented network
> — no address, hostname or device above belongs to anyone. Run it yourself to
> get the same inventory in about a second, without pointing Tessera at anything
> you own.

## Architecture — the one rule

> Full detail in **[ARCHITECTURE.md](ARCHITECTURE.md)** — the data model, the
> collectors, the confidence discipline, and why identification refuses to answer
> more often than it guesses. It is also the referent for the `§` markers in the
> source comments.

There is **one append-only observation log**, and **every collector writes to it
in the same shape**. The reconciliation engine reads the log and folds it into
current entities. Nothing else talks to the entity tables directly.

```
 collectors (many)            one sink              derived state
  passive sensor  ┐
  active prober   ┤
  UniFi poller    ┼──▶  observation log  ──▶  reconciliation  ──▶  entities
  Fingerbank      ┤      (append-only)          engine            (hosts, addrs,
  manual          ┘                                                 subnets, …)
                                                                        │
                                                                        ▼
                                                              query API / UI / export
```

The entity layer is **fully rebuildable by replaying the log from empty** — this
is an enforced invariant, not an aspiration.

## Build & run

Requires Go 1.26+.

The default build is **pure Go** (no cgo) and produces a single static binary,
but it cannot capture packets. To enable the **passive sensor**, build with the
`pcap` tag, which links libpcap (and so needs libpcap headers + a C toolchain):

```sh
go build -tags pcap -o tessera ./cmd/tessera   # passive sensor enabled (needs libpcap)
```

The pure-Go build still runs everything else (UniFi poller, reconciliation,
API/export); the sensor simply logs that capture is unavailable.

```sh
go build -o tessera ./cmd/tessera   # pure Go, no capture

# See the whole pipeline without touching a network: seed synthetic
# observations through the real write path, reconcile, print entities.
# The demo writes only to its own data directory, ./tessera-demo (-data to
# change it), never to the database a config names.
./tessera demo

# -full seeds a larger invented network (25 devices, 3 subnets, services,
# topology and a real disagreement), enough to explore the UI with. The
# demo config serves it on 127.0.0.1:10404 with nothing scanning. Run both
# from the repository root: configs/demo.yaml and the tessera-demo directory
# it reads are relative paths, resolved from the working directory.
./tessera demo -full
./tessera run -config configs/demo.yaml

# Capture a redacted regression fixture for a device that is identified wrong.
./tessera fixture -subject 192.168.1.42 -note "what the device really is"

# Apply schema migrations and exit.
./tessera migrate -config configs/tessera.example.yaml

# Export the inventory (JSON/CSV, or NetBox/phpIPAM import files). Hidden
# devices are left out unless -include-hidden is given.
./tessera export -config configs/tessera.example.yaml -list
./tessera export -config configs/tessera.example.yaml -format netbox-ips.csv -out ips.csv

# Replay a copy of a database with this build and list, host by host, every
# classification that would change. Exit 0: no differences, 1: differences,
# 2: error. The file is only read; take the copy with sqlite3 ".backup".
# Reconcile thresholds come from /etc/tessera/config.yaml when it exists
# (-config to choose another file, -config none for the defaults).
./tessera diff -db tessera-copy.db
./tessera diff -db tessera-copy.db -json -against ./tessera-previous

# Run the daemon (reconcile loop; Ctrl-C for graceful shutdown).
./tessera run -config configs/tessera.example.yaml
```

`run` and `migrate` need `-config`, naming a file that exists; packaged
installs use `/etc/tessera/config.yaml`, which the systemd unit and the
container image pass. Without one they stop with an error that names the
path they looked for. Through 1.1.x a missing file meant the built-in
defaults: the database in `/var/lib/tessera` and the server on every
interface, which a mistyped path never intended.

With the daemon running, the inventory UI + read API are at **http://<host>:10404**
(it binds all interfaces by default; set `api.listen_addr: 127.0.0.1:10404` for
localhost-only). The UI opens on the network floor: each IPv4 network as a
mosaic of its address space, one tile per address, colored by device family and
marked by state, with a sortable list of the same addresses. It also shows the
full inventory, per-host detail with full observation-history provenance, conflicts, new/unexpected
devices, and lets you annotate hosts (name, device class, "expected", notes) — those
annotations are authoritative and survive future discovery.

Secrets are supplied via the environment only, never the config file:
`TESSERA_UNIFI_PASSWORD`, `TESSERA_UNIFI_API_KEY`, `TESSERA_FINGERBANK_KEY`,
`TESSERA_SNMP_COMMUNITY`, `TESSERA_API_TOKEN`.

## System requirements

Tessera is light — it's idle between cycles (UniFi poll 5m, probe sweep 15m,
reconcile 30s), and the reconciler *streams* the log rather than loading it, so
memory tracks the number of devices, not the log size.

| | Minimum | Recommended | Passive sensor on a busy SPAN |
|---|---|---|---|
| **CPU** | 1 vCPU | 1–2 vCPU | 2 vCPU |
| **RAM** | 256 MB | 512 MB – 1 GB | 1 GB+ |
| **Disk** | 2 GB | 8 GB | 8 GB+ |

Idle RAM is typically ~50–150 MB. **Disk is driven by the append-only observation
log** — pollers re-emit the same facts each cycle, so the log would grow ~0.1–0.5
GB/month for a typical UniFi + active-probe `/24`. To bound it, Tessera runs
**log compaction** every `reconcile.compact_interval` (default 6h), collapsing
repeated identical observations to their first + latest occurrence (which keeps
first-seen/last-seen and the reconciled result exact). For a Proxmox CT, **1 vCPU
/ 1 GB RAM / 8 GB disk** is a comfortable starting point. `tessera setup` warns
if free disk or memory is below the recommended floor.

## Deploy

Releases ship a pure-Go static binary for `linux/amd64` and `linux/arm64`, plus
`.deb` / `.rpm` / `.apk` packages and tarballs (built with GoReleaser).

### Debian / Ubuntu (and Proxmox LXC)

```sh
# native package — installs the binary, a systemd unit, /etc/tessera/config.yaml
# (a conffile, preserved across upgrades), and a dedicated `tessera` user, and
# starts the service:
sudo apt install ./tessera_<version>_linux_amd64.deb     # or: dpkg -i
```

Then **finish setup in your browser** — open `http://<host>:10404` (it listens on
all interfaces by default). The first-run wizard asks for a one-time setup token,
so only someone with access to the host can claim a new install. Read it with
`sudo cat /var/lib/tessera/setup-token` or find it in the service log
(`journalctl -u tessera`). Then create your admin account and, if you like,
choose which networks to scan and which sources to connect. Nothing is probed
until you confirm the ranges.

(For localhost-only, set `api.listen_addr: 127.0.0.1:10404`. To let the first
visitor create the admin without a token, as 1.x did, set
`api.require_setup_token: false`.)

For scripted/community-scripts installs, `tessera setup -non-interactive -admin-user …
-admin-password … -bind lan …` writes the config + env non-interactively instead of
using the web wizard. The settings-secret master key auto-generates in the data dir
(`secret.key`) when `TESSERA_SECRET_KEY` isn't set.

This is the path that maps cleanly onto the
[community-scripts.org](https://community-scripts.org/) (ProxmoxVE Helper-Scripts)
framework — a CT install is essentially "fetch the `.deb`, `dpkg -i`".

### Docker

```sh
docker compose up -d        # see docker-compose.yml
```

The image binds all interfaces, so the UI is reachable through the published port
with no extra config. Browse to it and create your admin account on first run;
the setup token is in `docker compose logs` and in `setup-token` in the data volume.

### Users, settings, and exposing the UI

The UI has a **login page** and **multi-user accounts** with three roles: **admin**
(full control, including settings, users, API tokens and backup), **operator**
(curates the inventory and exclusions, no settings or credentials) and **viewer**
(read-only, and never shown hidden devices).
On first run the admin account is created with the one-time setup token; add more
users in **Settings → Users**.

A sign-in lasts seven days. The database keeps only a hash of each session
token, so a copy of it holds no working sign-in. Backups leave sessions out
entirely, and restoring one signs everyone out, including the admin who ran
the restore: sign in again with an account from the backup.

Most configuration is editable at runtime in **Settings** (UniFi, SNMP, Fingerbank
with **connection tests**, active prober, server port/TLS, device icons), persisted
in the database. UI-entered credentials are **encrypted at rest** with a master key
(`TESSERA_SECRET_KEY`, or auto-generated at `/var/lib/tessera/secret.key`).
Settings that reconfigure collectors prompt a one-click **restart to apply**.

The server **binds all interfaces by default** (set `api.listen_addr: 127.0.0.1:10404`
for localhost-only). If the port or the data directory is already in use, most
often by a second Tessera, `tessera run` changes nothing and exits with status
78, which the systemd unit does not restart on; the journal says which one. Set `api.tls: true` to serve over a self-signed certificate so
credentials aren't sent in cleartext. First-run setup needs the one-time setup
token unless `api.require_setup_token: false`. Repeated failed sign-ins from one address
are locked out with an increasing delay, and state-changing requests from another
origin are refused — behind a reverse proxy over plain HTTP, pass the original
host through (`Host` or `X-Forwarded-Host`) or the UI's own writes will be
refused too. Failed sign-ins and wrong setup tokens are counted per connecting
address, and Tessera ignores forwarding headers for this, so behind a proxy
everyone shares one count: someone else's guessing can lock you out as well.
A sign-in lockout lasts up to five minutes and a setup-token lockout up to
one; restarting Tessera clears both. An optional bearer token
(`TESSERA_API_TOKEN`, admin-level) authenticates scripts via `Authorization: Bearer …`.

### Excluding devices

An exclusion tells Tessera to leave something alone. The target is an IP
address, a CIDR range, a MAC address (followed to whatever addresses the device
holds now) or a host name (resolved at the start of every sweep). Each has a
reach:

- **no-probe:** the active prober never sends the device a packet, including on
  an on-demand rescan. Passive and controller data still arrive.
- **no-alert:** the device is listed, but never alerts or enters review. The 1.x
  *Ignore* action creates one of these, and upgrading from 1.x turns every
  ignored device into one.
- **hidden:** both of the above, and the device is left out of lists and
  exports unless an operator or admin asks for it with `include_hidden=true`
  (`tessera export -include-hidden` on the command line). Hidden is access
  control for viewers: a viewer's `include_hidden` is ignored, and no read
  tells a viewer anything about a hidden device. Its address shows as free on
  the map, its events and observations are left out, its host page is not
  found, and the hidden exclusion itself is not listed.

Add them on the **Exclusions** screen (under Keeping out; operators and admins) or through the API
(`GET/POST /api/v1/exclusions`, `PATCH` and `DELETE /api/v1/exclusions/{id}`; writes need
an operator token and are audited). An exclusion can expire, and its reason is
shown on every device it covers. If a host name stops resolving, Tessera keeps
excluding the addresses it last resolved to and logs a warning. A range wider
than a /16 needs `confirm_broad: true`. Accepting a security finding is still
done separately, on the Security page.

Exclusions govern discovery probes, not integrations: the endpoints you
configure (the UniFi controller, Proxmox hosts, the DNS server, Fingerbank,
webhooks) are contacted even if an exclusion covers their address.

**Honeypots.** A UniFi gateway can run a honeypot at an address you choose, and
it reports anything that connects to it as a security detection. With the UniFi
integration on, Tessera reads that address from the controller and excludes it
from probing before its first sweep, so Tessera never shows up as the suspect.
These exclusions carry the origin `controller`, follow the controller's setting,
and can't be deleted in Tessera; change the honeypot on the controller instead.
The honeypot itself appears as a device of class `decoy`. If the controller is
unreachable when Tessera starts, the first sweep waits up to 90 seconds and then
runs with the honeypot exclusions it already had.

**UniFi names and port counts.** Tessera ships no Ubiquiti data. It names
UniFi gear and counts switch ports from what your controller reports: a
device's display name, short name or model code, its port table, and a
client's fingerprint name. For product names the controller does not give, you
can turn on **Download Ubiquiti's device list** under Settings → Sources (or
`unifi.device_list: true`). It is off by default. When on, Tessera downloads
Ubiquiti's public device list from static.ui.com to its data directory, at most
once a week, keeps the last good copy, and uses it for names and port counts;
using the list is subject to Ubiquiti's terms. Turning it off removes the copy.
Without a port count from either, the patch-panel view shows only the ports in
use and says so.

Tessera also looks for decoys no controller reports: a device with at least
three open ports where both SSH and a web port accept a connection and then send
nothing at all. This needs service banners on (`discovery.active_banners`), and
in practice it applies to devices on other subnets, since a device on Tessera's
own segment usually has a vendor MAC that already identifies it. Tessera
suggests an exclusion and leaves it pending until you approve it in
**Exclusions**, and withdraws the suggestion if the device later
answers. Deleting a suggestion declines it, and Tessera won't suggest that
address again.

Set `active_probe.auto_exclude_suspected_decoys: true` to apply suggestions
without waiting. An automatic exclusion does not expire, and Tessera never
probes the address to check on it. It is lifted only when something other than
a probe shows a real device there: a DHCP lease for the address, or the
controller listing a client at it, seen after the exclusion was made. A decoy
does neither. Once lifted, the address is probed like any other. You can
delete an automatic exclusion yourself at any time.

When the controller stops declaring a honeypot, its exclusion is removed and a
device that takes over the address is shown normally.

Until the controller's honeypot list has been read after a start, the SNMP
**Test** button in Settings refuses to send anything.

**Downgrading.** Version 1.1.2 knows only the *Ignored* flag. Going back to it
keeps the devices that were ignored before the upgrade, but every exclusion
made since is lost: `no-probe` and `hidden` devices are probed and listed again,
and devices ignored after the upgrade come back into review. Restore the pre-upgrade backup rather than
pointing 1.1.2 at a 2.0 database.

### Devices with no MAC

A device on another VLAN is seen through a router, so Tessera has no MAC for it
unless a controller reports one. Before 2.0 such a device was keyed by its
address (`ip:…`) and became a new device whenever the address changed. Tessera
now keys it on an identifier the device publishes itself, strongest first:

| Key | Identifier | Read from |
|---|---|---|
| `udn:` | UPnP device UDN | one unicast SSDP search (UDP 1900) |
| `hap:` | HomeKit Device ID | the `_hap._tcp` record the mDNS query already returns |
| `sshfp:` | SSH host key fingerprint, as `ssh-keygen -l` prints it | an SSH key exchange on port 22, stopped once the server has sent and signed its host key |
| `tlsfp:` | SHA-256 of a self-signed TLS certificate | a TLS handshake on 443, 8443, 9443, 8006 or 5001 |

The SSH and TLS probes run only on ports the scan found open, send no user
name or credentials, and respect `no-probe` exclusions like every other probe.
`discovery.active_identity: false` (or **Settings → Discovery**) turns off all
four identifiers, the HomeKit id included. A MAC always wins: when one appears
for the device, the host is re-keyed to it, and its annotations and merges move
with it. When another device starts answering on an address the old one left,
the address goes to the new device.

An identifier seen on two devices at once identifies nothing. A host key
copied into every VM built from one template is marked shared and links none
of them, and any host it had already linked comes apart again. Clones that
are never running at the same time look like one device that moved, until a
sweep finds both. With a probe cycle of ten minutes or less, a device that
moves also looks like two devices at once, so identifiers stop following
moves; the default cycle is 15 minutes.

### What Tessera can and cannot see

`GET /api/v1/coverage` answers two questions about this install. The first is
which identification rules and identity probes have fired on this network: for
each one, how many hosts it matches now, how many it helped classify, and when
it last fired. A rule or probe that has never fired is listed with
`fired: false`, which usually means the network has no such device, and
sometimes means the probe never ran.

The second is what the install cannot see, each entry with a sentence the
interface shows as written: an unprivileged container, packet capture off,
ICMP off or unavailable (and whether ICMP uses a datagram socket or the raw
socket fallback), configured scopes the sweep skips, a controller or source
that could not be read, and ranges excluded from probing.

It also reports each polling collector's health. A controller that suddenly
reports 3 clients instead of its usual 50 is broken, and so is one that cannot
be read at all; in neither case have the devices left.

- **Collapse.** A cycle below `health.collapse_fraction` (default 0.5) of the
  collector's median raises a warning. The warning arms after
  `health.collapse_min_cycles` (default 6) cycles, and only for a collector
  that usually reports at least four devices. The median is frozen while the
  warning lasts.
- **Unreachable.** A cycle that cannot read its devices raises a warning that
  lasts until a cycle succeeds.
- **Partial read.** When one Proxmox node or one DNS source cannot be read,
  only the devices that part reported last time are held; the parts that read
  fine are trusted as usual.
- **While either lasts,** a device that only that collector had seen is not
  reported offline: no event, no webhook, no availability change.
- **When the collector recovers,** the devices it reports again come back with
  no event. The ones it still does not report get a full `stale_after` from
  the recovery to reappear, and are then reported offline together, in one
  notification.
- **No device is held for longer than `health.collapse_window`** from when it
  was last seen, even if the collector keeps failing. A device released this
  way is reported offline as of when it was last seen, in one notification
  with the others released at the same time; if they come back, their returns
  are summarized too.
- **If the network really did get smaller,** a collapse that lasts
  `health.collapse_window` (default 48 hours) is accepted: the smaller count
  becomes the usual one, and the devices still missing are reported offline at
  once, in one notification. Each still has its own `device_offline` event in
  the change history. The window must be at least 6 hours longer than
  `reconcile.stale_after`, so every missing device is stale by then; the
  configuration is refused otherwise.

The rule counts describe the network now: `hosts` is how many hosts a rule
currently matches, not how many times it has ever fired. A rule that matched a
device since forgotten reads 0 hosts and keeps its `last_fired` time.

### When you correct Tessera

A device class, OS, model or hostname you set by hand always wins, and Tessera
keeps what it would have shown instead. `GET /api/v1/corrections` lists the
devices where the two disagree, and ranks the rules by how often you overrode
them. On a corrected device, its ledger lists the corrections and offers
**Report this**: a redacted
regression fixture with your answer as its expectation, and issue text to go
with it. Your Tessera builds both and sends them nowhere. Values you typed by
hand, such as a model, are kept as typed, so read both files before you post
them.

### Enabling the passive sensor

The packaged binaries are pure-Go and have no capture support. To run the passive
sensor, build with the `pcap` tag on the target host (needs libpcap):

```sh
sudo apt install -y libpcap-dev
CGO_ENABLED=1 go build -tags pcap -o tessera ./cmd/tessera   # or: make build-pcap
```

In a Proxmox LXC, capture also needs the container to reach the NIC in promiscuous
mode (a privileged/`features`-enabled CT, or a mirror/SPAN passed through) — the
default UniFi + active-prober setup needs none of that.

## Layout

```
cmd/tessera/          entrypoint + subcommands (run | setup | migrate | demo | fixture | export | diff | version)
internal/config/       config loader (YAML file + env secrets, validation)
internal/observation/  the append-only log: types, enums, write sink, buffered writer
internal/entity/       reconciled entity types (§3.2)
internal/reconcile/    log → entity fold — the §3.3 reconciliation engine
internal/store/        storage seam (interfaces) + sqlite implementation + migrations
internal/netid/        MAC/IP normalization, randomized-MAC detection (§6)
internal/collector/    passive/ (M3), unifi/ (M3.5), active/ (M4), fingerbank/ (M5)
internal/oui/          bundled offline IEEE OUI → vendor table (M5)
internal/secret/       AES-GCM encryption for settings secrets at rest (M10)
internal/account/      multi-user accounts, roles, sessions (M10)
internal/settings/     DB-backed runtime settings overlay (M10)
internal/icons/        device → icon auto-mapping (M12)
internal/api/          read API (provenance) + annotation write path + auth (M6/M8)
internal/web/          embedded web UI (M6); 2.0 tokens, Atkinson Hyperlegible Next (vendored, OFL)
internal/export/       JSON/CSV + NetBox/phpIPAM export generators (M7)
internal/exclusion/    exclusions: target parsing, the prober's guard, applying reach to hosts (2.0 E2)
internal/decoy/        the suspected-decoy heuristic and its suggestions (2.0 E3)
internal/health/       collector collapse warning and the offline hold (2.0 E6)
internal/coverage/     GET /api/v1/coverage: rule coverage and what the install cannot see (2.0 E6)
deploy/                systemd unit + nfpm maintainer scripts (M8)
.goreleaser.yaml       multi-arch release: binaries + .deb/.rpm/.apk (M8)
Dockerfile, Makefile   container build + dev/release tasks (M8)
internal/app/          daemon wiring & lifecycle
configs/               example configuration
```

## Contributing

Bug reports and detection improvements are welcome — especially *"I own device
X and Tessera calls it the wrong thing"*, which is the most useful issue this
project can receive.

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Tessera holds a stricter line
than most projects on what counts as knowing something: **absence is never a
fact**, refuse rather than guess, and confidence is a claim about evidence
rather than a lever for winning arguments. That document explains why.

For a detection specifically, [docs/adding-a-detection.md](docs/adding-a-detection.md)
is the full recipe — including the port gate that has silently killed two probes,
and how to test a device the maintainer does not own.

Security issues: please report privately — see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).

Tessera embeds several third-party data files (device-model and fingerprint
tables) and links a handful of Go modules. Those are cataloged in
[NOTICE.md](NOTICE.md) — **including four entries whose redistribution terms are
not yet confirmed**, which are marked there rather than glossed over. Resolve
those before repackaging or vendoring the data files; they are separable from
the identification engine.
