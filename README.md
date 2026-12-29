# Tessera

**Discovery-first IPAM for home labs and small networks.**

A *tessera* is one of the small tiles a mosaic is built from. Tessera builds a
picture of your address space (who holds which IP, on which subnet or VLAN, on
what device) out of many small observations, and it discovers those records
itself instead of asking you to type them in.

Traditional IPAM is a database a person seeds and maintains. Tessera keeps a
continuously reconciled view of what is actually on the network, assembled from
passive and active signals, which you then annotate and correct.

- **Open source and self-hosted.** One static binary, pure-Go SQLite, no cgo.
- **Read-only toward the network.** Tessera observes and probes. It never
  writes to switches, controllers, DHCP servers or any other device.
- **No phone-home, no telemetry.** Observation data stays on the host. The only
  outside lookups are ones you turn on: Fingerbank and the Ubiquiti device list,
  both off by default.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mosaic-dark.png">
  <img alt="The Tessera network view: a /24 drawn as a mosaic of 256 tiles, one per address, colored by device family, with the network rail on the left and the change summary across the top." src="docs/screenshots/mosaic-light.png">
</picture>

The network view. Each tile is one address, colored by what kind of device holds it. A notched corner marks a device that sources disagree about.

<img alt="A device panel for a NAS showing where each claim came from: kind, model, maker and operating system with confidence and sources, a disagreement between two sources with buttons to keep either answer, and the actions to correct, rename, tag, keep out or rescan." src="docs/screenshots/device.png">

A device page shows the evidence behind every claim, and lets you settle a disagreement or correct a claim directly.

Screenshots use the built-in demo network (`tessera demo -full`): invented names, documentation-range hardware addresses and made-up private subnets.

## What it does

- **The network as a mosaic.** Each IPv4 network is drawn as one tile per
  address, colored by device family and marked by state, next to a sortable
  list of the same addresses. A rail on the left lists your networks and the
  other views.
- **Device pages that show their evidence.** Every name, class, model and
  operating system on a device page says which source reported it and which
  rule decided it, with the full observation history behind it. A value you set
  by hand always wins, and the page keeps what Tessera would have shown instead.
- **Changes.** What appeared, left, came back, changed or moved since you last
  looked, along with new disagreements between sources, security findings and
  collector trouble.
- **Exclusions and honeypots.** Tell Tessera to leave an address, range, MAC or
  host name alone, at one of three levels. Honeypots that a UniFi controller
  declares are excluded from probing automatically, and addresses that look
  like decoys are suggested for exclusion.
- **Coverage and collector health.** Tessera reports what it cannot see from
  where it runs, which identification rules have fired on your network, and
  when a source suddenly reports far fewer devices than usual. A broken source
  is not read as devices going offline.
- **Accounts and roles.** Admin, operator and viewer roles, API tokens with an
  optional expiry, and sign-out everywhere else. Viewers never see hidden
  devices.
- **Two-step sign-in.** A six-digit code from an authenticator app after the
  password: Microsoft Authenticator, Google Authenticator or any app that
  supports standard time-based codes. Required for administrators, optional
  for everyone else, with single-use recovery codes.
- **Light, dark or system appearance**, plus text size and density, chosen per
  user from the switch in the header.
- **Exports and diffs.** JSON and CSV exports, NetBox and phpIPAM import files,
  and `tessera diff` to see how a new build would classify an existing database
  before you upgrade.

Sources it reads from: active probing (TCP connect, ICMP, mDNS, SSDP, SNMP and
light service banners), a UniFi controller, Proxmox VE, DHCP leases, DNS,
optional Fingerbank lookups, and an optional passive packet sensor.

To see the interface without pointing Tessera at anything you own, run the
demo, which seeds an invented 25-device network (see
[Building from source](#building-from-source)).

## Install

Releases ship a pure-Go static binary for `linux/amd64` and `linux/arm64` as
`.deb`, `.rpm` and `.apk` packages and as tarballs, with a `checksums.txt` for
every file. Download them from the
[releases page](https://github.com/breed007/Tessera/releases).

### Install script (Debian, Ubuntu and other systemd Linux)

```sh
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/breed007/Tessera/main/scripts/install.sh)"
```

The script finds the latest release, downloads the package for your
architecture and checks it against the release's `checksums.txt` before
installing anything; a mismatch stops it with nothing changed. It installs the
`.deb` with apt where apt exists, the `.rpm` with rpm where rpm exists, and
otherwise unpacks the tarball and installs the binary, the systemd unit and a
minimal config from it.

### Packages

```sh
sudo apt install ./tessera_2.0.0_linux_amd64.deb     # Debian, Ubuntu, Proxmox LXC
sudo rpm -Uvh tessera_2.0.0_linux_amd64.rpm          # Fedora, RHEL and similar
```

The packages install the binary, a systemd unit, `/etc/tessera/config.yaml`
(kept across upgrades) and a dedicated `tessera` user, and start the service.
The fully annotated reference config is installed at
`/usr/share/doc/tessera/tessera.example.yaml`. The `.apk` carries the same
files; Alpine does not use systemd, so you start the binary yourself.

To check a download by hand, fetch `checksums.txt` from the same release and run
`sha256sum --check --ignore-missing checksums.txt`.

### Proxmox VE container

`scripts/proxmox-ct.sh` runs on the Proxmox host. It creates a small
unprivileged Debian container, installs a `.deb` you point it at (`DEB_URL` or
`DEB_FILE`), starts Tessera and prints the setup token. The header of the script
lists every setting it accepts.

### Docker

No image is published. Build and run one from a checkout:

```sh
docker compose up -d        # builds the image; see docker-compose.yml
```

The image is the pure-Go build on a distroless base, running as a non-root
user, and binds all interfaces so the published port works without extra
config. The setup token is in `docker compose logs` and in `setup-token` in the
data volume. For ICMP liveness, uncomment `cap_add: NET_RAW` in
`docker-compose.yml`. A container on Docker Desktop sees the network from inside
a VM, so discovery works best with Docker on a Linux host.

### First run

Open `http://<host>:10404`. Tessera listens on all interfaces by default. The
first-run wizard asks for a one-time setup token, so only someone with access to
the host can claim a new install. Read it with
`sudo cat /var/lib/tessera/setup-token` or find it in the service log
(`journalctl -u tessera`). Then create the admin account and set up two-step
sign-in: scan the QR code with an authenticator app on your phone, enter the
code it shows, and save the recovery codes. After that, if you like, choose
which networks to scan and which sources to connect. Nothing is probed until
you confirm the ranges.

For scripted installs, `tessera setup -non-interactive -admin-user …
-admin-password … -bind lan …` writes the config and environment file instead
of using the web wizard. The admin name follows the rules for any new user
name, such as the 64-character limit, and setup refuses a name the daemon
would refuse at first run. The master key that encrypts stored credentials is
generated in the data directory (`secret.key`) when `TESSERA_SECRET_KEY` is not
set.

## Upgrading to 2.1

**Administrators set up two-step sign-in at their next sign-in.** The upgrade
(migration 0033) signs administrators out. When they sign in again, Tessera
asks for the password, then shows a QR code to scan with an authenticator app
(Microsoft Authenticator, Google Authenticator or another standard app), and
then ten recovery codes to keep. Have a phone at hand before you upgrade.
Operators and viewers stay signed in and can turn it on under **Settings →
Your account**. API tokens keep working.

If an administrator loses the app and the recovery codes, another
administrator can reset it in **Settings → Users**; a sole administrator can
run `sudo tessera user reset-2fa -config /etc/tessera/config.yaml -user <name>`
on the host (see [SECURITY.md](SECURITY.md#two-step-sign-in)). The
[2.1.0 release notes](docs/release-notes-2.1.0.md) have the details.

## Upgrading from 1.x

Back up first: **Settings → Backup and restore**, or
`sudo sqlite3 /var/lib/tessera/tessera.db ".backup /root/tessera-pre-2.0.db"`.
Then install the 2.0 package over the old one, or run the install script again.
The database is upgraded in place when the service starts.

What changes for an existing install:

- **Everyone signs in again once.** Sessions are now stored only as a hash of
  their token, and the upgrade (migration 0032) drops the existing ones. API
  tokens keep working.
- **The data directory becomes private.** `/var/lib/tessera` is kept at mode
  0750, Tessera runs with umask 0027, and the package removes other users'
  access from the files already there.
- **Ignored devices become `no-alert` exclusions**, so nothing you suppressed
  comes back into review.
- **Controller honeypots are excluded from probing** as soon as the UniFi
  integration is on.
- **Bundled Ubiquiti product data is gone.** UniFi names and port counts now
  come from your controller, with an optional download described under
  [UniFi names and port counts](#unifi-names-and-port-counts).
- **`run` and `migrate` need `-config`** naming a file that exists. Packaged
  installs already pass `/etc/tessera/config.yaml`. Through 1.1.x a missing
  file silently meant the built-in defaults.
- **`/api/v1` is unchanged for integrations.** New endpoints and fields are
  additions.

To check classification before you commit to the upgrade, run the new binary's
`tessera diff` against a copy of the 1.x database (see
[Building from source](#building-from-source)). Downgrading in place is not
supported; see [Downgrading](#downgrading). The full list of changes is in the
[2.0.0 release notes](docs/release-notes-2.0.md).

## Configuration

Most settings are edited at runtime in **Settings** and stored in the database.
The config file covers what has to be known at startup, and is the place for
scripted deployments.

- `/etc/tessera/config.yaml` is the live config for packaged installs. It starts
  as [`configs/tessera.minimal.yaml`](configs/tessera.minimal.yaml).
- [`configs/tessera.example.yaml`](configs/tessera.example.yaml) documents
  every key with its default.
- Secrets come from the environment only, never the config file:
  `TESSERA_UNIFI_PASSWORD`, `TESSERA_UNIFI_API_KEY`, `TESSERA_FINGERBANK_KEY`,
  `TESSERA_SNMP_COMMUNITY`, `TESSERA_API_TOKEN` and `TESSERA_SECRET_KEY`.
  Credentials entered in the UI are encrypted at rest with the master key.
- The API is described by `GET /api/openapi.json` on a running instance. Pin
  `/api/v1` for integrations, and authenticate with a token from
  **Settings → API tokens** sent as `Authorization: Bearer <token>`.

## Architecture: the one rule

Full detail is in **[ARCHITECTURE.md](ARCHITECTURE.md)**: the data model, the
collectors, the confidence discipline, and why identification declines to
answer more often than it guesses. It is also the referent for the `§` markers
in the source comments.

There is **one append-only observation log**, and **every collector writes to it
in the same shape**. The reconciliation engine reads the log and folds it into
current entities. Nothing else writes to the entity tables.

```
 collectors (many)            one sink              derived state
  active prober   ┐
  passive sensor  ┤
  UniFi, Proxmox  ┤
  DHCP, DNS       ┼──▶  observation log  ──▶  reconciliation  ──▶  entities
  Fingerbank      ┤      (append-only)          engine            (hosts, addrs,
  manual          ┘                                                 subnets, …)
                                                                        │
                                                                        ▼
                                                              query API / UI / export
```

The entity layer can be rebuilt by replaying the log from empty, and the test
suite enforces that.

## Building from source

Requires Go 1.26 or later.

The default build is pure Go (no cgo) and produces a single static binary, but
it cannot capture packets. Everything else works: the prober, the controller
and Proxmox pollers, reconciliation, the UI and the API. To enable the passive
sensor, build with the `pcap` tag, which links libpcap and so needs the libpcap
headers and a C toolchain (see
[Enabling the passive sensor](#enabling-the-passive-sensor)).

```sh
go build -o tessera ./cmd/tessera              # pure Go, no capture
go build -tags pcap -o tessera ./cmd/tessera   # passive sensor (needs libpcap)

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
./tessera fixture -subject 192.0.2.42 -note "what the device really is"

# Apply schema migrations and exit.
./tessera migrate -config configs/tessera.example.yaml

# Clear one account's two-step sign-in and sign it out everywhere, for an
# administrator locked out of the app and the recovery codes.
./tessera user reset-2fa -config configs/tessera.example.yaml -user ada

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

`run`, `migrate` and `user reset-2fa` need `-config`, naming a file that exists. Without one they
stop with an error that names the path they looked for.

The [Makefile](Makefile) wraps the common tasks: `make build`, `make build-pcap`,
`make test`, and `make snapshot` for a local GoReleaser build of every package
into `dist/`.

## System requirements

Tessera is light. It is idle between cycles (UniFi poll 5m, probe sweep 15m,
reconcile 30s), and the reconciler streams the log rather than loading it, so
memory tracks the number of devices, not the log size.

| | Minimum | Recommended | Passive sensor on a busy SPAN |
|---|---|---|---|
| **CPU** | 1 vCPU | 1–2 vCPU | 2 vCPU |
| **RAM** | 256 MB | 512 MB – 1 GB | 1 GB+ |
| **Disk** | 2 GB | 8 GB | 8 GB+ |

Idle RAM is typically 50–150 MB. Disk use is driven by the append-only
observation log. Pollers re-emit the same facts each cycle, so the log would
grow about 0.1–0.5 GB a month for a typical UniFi and active-probe `/24`. To
bound it, Tessera compacts the log every `reconcile.compact_interval` (default
6h), collapsing repeated identical observations to their first and latest
occurrence, which keeps first-seen, last-seen and the reconciled result exact.
For a Proxmox container, **1 vCPU, 1 GB RAM and 8 GB of disk** is a comfortable
start. `tessera setup` warns if free disk or memory is below the recommended
floor.

## Running Tessera

### Users, settings, and exposing the UI

The UI has a **login page** and **multi-user accounts** with three roles: **admin**
(full control, including settings, users, API tokens and backup), **operator**
(curates the inventory and exclusions, no settings or credentials) and **viewer**
(read-only, and never shown hidden devices).
On first run the admin account is created with the one-time setup token; add more
users in **Settings → Users**.

**Two-step sign-in** asks for a six-digit code from an authenticator app after
the password. It is required for administrators, who set it up at their first
sign-in, and optional for operators and viewers, who turn it on under
**Settings → Your account**. Ten single-use recovery codes are shown once when
it is set up. **Settings → Users** shows who has it on and lets an
administrator reset someone else's. Once it is on, moving it to a new app or
turning it off asks for a code from the app or a recovery code, not the
password. Promoting someone to administrator signs them out and they set it up
at their next sign-in; a demoted administrator keeps it on and may turn it
off. The secret is encrypted with the same
master key as stored credentials; restoring a backup onto a server with a
different `secret.key` means each affected account signs in once with a
recovery code and sets up its app again. See
[SECURITY.md](SECURITY.md#two-step-sign-in).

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
- **no-alert:** the device is listed, but never alerts or enters review. The
  *Ignore* action on a device creates one of these, and upgrading from 1.x
  turns every device ignored there into one.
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

### Downgrading

From 2.1.3 on, the database records the oldest version of Tessera that can
safely run it. A migration that older versions cannot run raises that
version, and a migration they can run leaves it alone. A Tessera older
than the recorded version refuses to start on the database (exit status
78), changes nothing, and says which version it needs. A Tessera that
meets it runs the database even if a newer version has used it, and notes
that in its log. A backup carries the same record, so restoring one that
needs a newer version is refused too.

The check uses the release compiled into Tessera, not the version a build
shows (a Docker image built with `--build-arg VERSION=<git hash>` still
checks as its release). Versions are `MAJOR.MINOR.PATCH`, and a
pre-release such as 2.2.0-rc1 sorts before 2.2.0 and after 2.1.x. A record
that is not a version, or more than one, means the database was edited or
damaged: Tessera refuses to start on it (exit status 78) and changes
nothing.

Today the record says 2.0.0: migration 0032 in 2.0.0 is the only change so
far that older versions cannot run. Versions before 2.1.3 do not read the
record, and they cannot be changed to:

- 2.1.2 runs a database that 2.1.3 has used.
- 2.0.0 and later refuse to restore a backup made by a newer version.
- Going back to 2.0.1 turns two-step sign-in off: administrators who set
  it up sign in with their password alone.
- 1.1.2 cannot run a 2.0 or later database. 2.0 changed how sign-ins are
  stored, and 1.1.2 cannot record one, so no one can sign in. It also
  knows only the *Ignored* flag, so every exclusion made since would be
  lost.

To go back to a version older than the database needs, stop Tessera,
install that version, and put back a copy of the database from before the
upgrade: one Tessera made itself (see
[Pre-upgrade backups](#pre-upgrade-backups)) or one you downloaded. Use the
steps in [Recovering a damaged database](#recovering-a-damaged-database),
which move the newer database's `-wal` and `-shm` aside with it. The
[2.1.3 release notes](docs/release-notes-2.1.3.md#downgrading) have the
details.

### Pre-upgrade backups

Before a start or `tessera migrate` applies migrations to a database, from
2.1.3 on, Tessera copies the database as it is into the `backups` folder
of the data directory (`/var/lib/tessera/backups` for a package install).
The copy is named after the last migration the database had and the UTC
time, such as `tessera-pre-0033-20261229T101500Z.db`. The log names it,
with its size, and `tessera migrate` prints it. Like a backup from
Settings, it leaves out sign-in sessions. The folder is open to the
service user only, and each copy is too.

Tessera keeps one copy for each of the last three starting points (the
migration a database had when it was upgraded), the newest, so the folder
holds at most three copies, and removes the rest. It removes only files named
exactly as it names them, and never touches anything else in the folder.
Nothing is copied when there is nothing to migrate, or for a new install.
The folder must be a real directory: Tessera refuses to start (exit
status 78) if `backups` is a symbolic link or a file, and makes it private
(0700) if other users can write it.

If the copy cannot be made, Tessera migrates nothing and stops with exit
status 1, so systemd tries again. A disk too full for the copy (about the
database's size plus a margin) gets a message saying how much space is
needed and how much is free. Free space, and the next start goes on. If
the copy was made but a migration then failed, the next attempt takes a
fresh copy, so the copy is always the database as it was just before the
upgrade ran, and removes the earlier attempt's copy. Repeated retries
never fill the folder or push out copies from other starting points.

The copy is the database as it was when the start began. Another program
that writes the database directly, such as a `sqlite3` session, can commit
after the copy is taken and before the upgrade finishes; that change is in
the upgraded database but not in the copy. Stop anything else that writes
the database before you upgrade.

To put a copy back, use the block in
[Recovering a damaged database](#recovering-a-damaged-database) with
`backup=` set to the copy, such as
`backup=/var/lib/tessera/backups/tessera-pre-0033-20261229T101500Z.db`. It
installs a copy of the file, so the one in `backups` stays.

### Recovering a damaged database

If Tessera stops with a message that the database is damaged ("database
disk image is malformed") or is not a database, restarting will not help.
Put a good copy back. The same steps put any database file back by hand,
such as the pre-upgrade backup when [downgrading](#downgrading).

A database in use has two companion files, `tessera.db-wal` and
`tessera.db-shm`. They belong to the file beside them: SQLite finds them by
name, and a `-wal` left next to a copy you put in place is replayed onto
it, bringing the damaged file's changes with it. So the three files move
aside together, and the good copy goes in alone.

For a package install (data in `/var/lib/tessera`, service user
`tessera`), run this as it stands, changing only `backup=` to the file to
restore. It runs as root because the data directory is open to the service
user only, and it stops at the first step that fails.

```sh
sudo sh -eu <<'END'
dir=/var/lib/tessera
backup=/root/tessera-backup.db
test -f "$backup"
systemctl stop tessera
aside="$dir/set-aside-$(date +%Y%m%d-%H%M%S)"
mkdir "$aside"
for f in tessera.db tessera.db-wal tessera.db-shm tessera.db.restore tessera.db.restore-journal; do
  if [ -e "$dir/$f" ]; then mv "$dir/$f" "$aside/"; fi
done
install -o tessera -g tessera -m 0640 "$backup" "$dir/tessera.db"
systemctl start tessera
echo "Restored $backup; the replaced files are in $aside"
END
```

The good copy can be a backup downloaded from **Settings → Backup and
restore** or one taken with `sqlite3 ".backup"`; both are a single
self-contained file. A restore that was waiting to be applied
(`tessera.db.restore`) is set aside too, so it does not replace the copy at
the next start.

To go back to `tessera.db.prev`, the database the last restore replaced,
use this block instead. It brings the file's own `-wal` along if it has
one:

```sh
sudo sh -eu <<'END'
dir=/var/lib/tessera
test -f "$dir/tessera.db.prev"
systemctl stop tessera
aside="$dir/set-aside-$(date +%Y%m%d-%H%M%S)"
mkdir "$aside"
for f in tessera.db tessera.db-wal tessera.db-shm tessera.db.restore tessera.db.restore-journal; do
  if [ -e "$dir/$f" ]; then mv "$dir/$f" "$aside/"; fi
done
mv "$dir/tessera.db.prev" "$dir/tessera.db"
if [ -e "$dir/tessera.db.prev-wal" ]; then mv "$dir/tessera.db.prev-wal" "$dir/tessera.db-wal"; fi
rm -f "$dir/tessera.db.prev-shm"
chown tessera:tessera "$dir/tessera.db"
chmod 0640 "$dir/tessera.db"
if [ -e "$dir/tessera.db-wal" ]; then chown tessera:tessera "$dir/tessera.db-wal"; chmod 0640 "$dir/tessera.db-wal"; fi
systemctl start tessera
echo "Put tessera.db.prev back; the replaced files are in $aside"
END
```

With Docker, stop the container and run the same steps against the
volume in a helper container, for example
`docker run --rm -it -v tessera-data:/var/lib/tessera -v /root:/root alpine sh`.
That shell is already root, so start the block at `dir=` (drop the
`sudo sh -eu <<'END'` and `END` lines and run `set -eu` first), leave out
the two `systemctl` lines, and use `65532:65532` (the image's user) in
place of `tessera:tessera`, in `install -o 65532 -g 65532` and `chown`.
Then start the container. For a tarball install, use your data directory and the
user Tessera runs as, and stop and start it the way you run it.

Tessera brings an older copy up to date as it starts. Keep the set-aside
files until the copy works. Credentials are stored encrypted with
`secret.key`, so a copy from another server needs that server's key, or the
credentials entered again.

The outcome of the last restore made in Settings, and the reason when one
was not applied, is shown in **Settings → Backup and restore**.

### UniFi names and port counts

Tessera ships no Ubiquiti data. Through 1.x it bundled UniFi lookup tables;
2.0 removed them. It names
UniFi gear and counts switch ports from what your controller reports: a
device's display name, short name or model code, its port table, and a
client's fingerprint name. For product names the controller does not give, you
can turn on **Download Ubiquiti's device list** under Settings → Sources (or
`unifi.device_list: true`). It is off by default, and only an admin can turn
it on. When on, Tessera downloads
Ubiquiti's public device list from static.ui.com to its data directory, at most
once a week, keeps the last good copy, and uses it for names and port counts;
using the list is subject to Ubiquiti's terms. Turning it off removes the copy.
The download honors the standard `HTTPS_PROXY` and `NO_PROXY` environment
variables. It never connects to a private or local address, with one
exception: the proxy those variables name. TLS still checks static.ui.com's
certificate through the proxy. Webhooks and Fingerbank follow the same
variables, so when a proxy is set, add a webhook target on your own network
(a chat server or Home Assistant on the LAN, say) to `NO_PROXY`.
Without a port count from either, the patch-panel view shows only the ports in
use and says so.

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
cmd/tessera/           entrypoint and subcommands (run | setup | migrate | demo | fixture | export | diff | version)
internal/config/       config loader (YAML file, environment secrets, validation)
internal/observation/  the append-only log: types, enums, write sink, buffered writer
internal/entity/       reconciled entity types (§3.2)
internal/reconcile/    log to entity fold, the §3.3 reconciliation engine
internal/store/        storage interfaces, the SQLite implementation and migrations
internal/netid/        MAC and IP normalization, randomized-MAC detection (§6)
internal/collector/    active/, passive/, unifi/, proxmox/, dhcp/, dns/, fingerbank/
internal/devicelist/   the opt-in Ubiquiti device-list download
internal/naming/       vendor, model and OS display names
internal/oui/          offline OUI to vendor table
internal/exclusion/    exclusions: target parsing, the prober's guard, reach applied to hosts
internal/decoy/        the suspected-decoy heuristic and its suggestions
internal/health/       collector collapse warning and the offline hold
internal/coverage/     GET /api/v1/coverage: rule coverage and what the install cannot see
internal/account/      accounts, roles, sessions
internal/secret/       AES-GCM encryption for stored credentials
internal/settings/     database-backed runtime settings
internal/api/          HTTP API, auth, and the embedded OpenAPI description
internal/web/          embedded web UI (no build step)
internal/export/       JSON/CSV and NetBox/phpIPAM export generators
internal/app/          daemon wiring and lifecycle
configs/               minimal, annotated example and demo configs
deploy/                systemd unit and package maintainer scripts
scripts/               install.sh and the Proxmox container script
docs/                  release notes, the 2.0 plan, spec and design, contributor guides
.goreleaser.yaml       multi-arch release: binaries, .deb/.rpm/.apk, checksums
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

Tessera embeds one third-party data file (Apple model names, MIT), a typeface
(SIL Open Font License) and a handful of Go modules. They are cataloged, with
their sources and licenses, in [NOTICE.md](NOTICE.md).
