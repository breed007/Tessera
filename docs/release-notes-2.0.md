# Tessera 2.0.0

Tessera 2.0 is a new interface and a reworked engine in one release. It reads
the same database as 1.1.x and upgrades it in place, but several defaults
change. Read the upgrade notes below before you install it over 1.x.

## What's new

- **A new interface.** The address space is drawn as a mosaic, one tile per
  address, with a network rail, a device ledger, a changes view, and screens
  for exclusions and accepted findings ("Keeping out") and for what Tessera can
  and cannot see. Light, dark and system appearance, text size and density are
  set per user. The interface was audited for keyboard use, screen readers,
  color vision and phone-width screens.
- **Exclusions.** One model replaces the separate suppression mechanisms of
  1.x. An exclusion targets an address, a range, a MAC or a host name, and
  reaches one of three levels: `no-probe`, `no-alert` or `hidden`. Each carries
  a reason that is shown wherever it takes effect.
- **Honeypots.** Honeypot addresses that a UniFi controller declares are
  excluded from probing automatically. Tessera also suggests an exclusion for an
  address that looks like a decoy, and waits for you to approve it unless you
  turn on automatic exclusion.
- **Devices with no MAC.** A device seen only through a router is now kept as
  the same device when its address changes, using an identifier the device
  publishes itself.
- **Better names.** Device names, models and operating systems are chosen with
  more care, and a manual correction keeps the value it replaced so you can see
  what Tessera would have said.
- **Coverage and collector health.** Tessera reports what it cannot see (an
  unprivileged container, packet capture turned off, an unreachable
  controller), and a source that suddenly reports a fraction of its usual
  devices is treated as broken rather than as devices going offline.
- **`tessera diff`.** Replays a database copy with the current build and shows
  what would change, so an upgrade can be checked before it is applied.
- **Accounts.** Three roles (admin, operator, viewer), API tokens with an
  optional expiry, "Sign out everywhere else", and a password change that ends
  your other sessions. Viewers never see hidden devices.

## Upgrade notes

Back up the database before upgrading (Settings → Backup and restore, or
`sqlite3 /var/lib/tessera/tessera.db ".backup /root/tessera-pre-2.0.db"`).

- **`run` and `migrate` need `-config`.** The file must exist. Packaged
  installs already pass `/etc/tessera/config.yaml`. In 1.1.x a missing file
  silently meant the built-in defaults; now Tessera stops with an error naming
  the path it looked for.
- **First-run setup needs a one-time token** on new installs. It is printed to
  the service log and written to `/var/lib/tessera/setup-token`. Set
  `api.require_setup_token: false` to go back to the 1.x behavior. Existing
  installs already have an admin and are not affected.
- **Controller honeypots are excluded from probing by default.** Tessera reads
  the list from the UniFi controller and never probes those addresses. When the
  list cannot be read, it keeps any exclusions it last read and says so on the
  sources screen.
- **Ignored devices become `no-alert` exclusions.** The upgrade turns every
  device marked *Ignored* in 1.x into a `no-alert` exclusion, so nothing you
  suppressed comes back into review.
- **Ubiquiti product data is no longer bundled.** Tessera names UniFi devices
  and counts switch ports from what your controller reports. For names the
  controller does not give, an admin can turn on **Download Ubiquiti's device
  list** under Settings → Sources (`unifi.device_list: true`). It is off by
  default. When on, Tessera downloads Ubiquiti's public list at most once a week
  and keeps it in its data directory; using it is subject to Ubiquiti's terms.
- **Everyone signs in again once.** Sign-in sessions are now stored only as a
  hash of their token, so a copy of the database holds no working sign-in. The
  upgrade drops the existing sessions.
- **Backups leave out sign-in sessions, and a restore signs everyone out**,
  including the admin who ran it. Sign in again with an account from the
  backup.
- **API responses are not cached.** Every `/api/` response carries
  `Cache-Control: no-store`. Deleting an API token or user that does not exist
  now returns 404, and so does a path under `/api/` that does not exist, as a
  JSON error like the rest of the API.
- **The data directory is private to the service.** In 1.x, systemd reset
  `/var/lib/tessera` to mode 0755 at every start and the database was created
  0644, so any local user could read the inventory and the password hashes.
  The unit now keeps the directory 0750 and starts Tessera with umask 0027,
  and the upgrade removes other users' access from the files already there.
  Tessera itself creates the database and backup copies readable only by its
  own user, which also covers Docker and installs without the unit.
- **Collector holds are logged when they change.** While a collector is down,
  the service log records when devices start being held, when the number
  changes and when the hold ends, instead of a line every 30 seconds.
- **`/api/v1` is unchanged for integrations.** New endpoints and fields are
  additions.

## Downgrading

Downgrading is not supported in place. Version 1.1.2 knows only the *Ignored*
flag: pointed at a 2.0 database, it keeps the devices that were ignored before
the upgrade, but every exclusion made since is lost, so `no-probe` and `hidden`
devices are probed and listed again. Restore the backup you took before the
upgrade instead.

## 1.x downloads withdrawn

The 1.x release binaries bundled Ubiquiti product data that Tessera may not
redistribute, so they have been withdrawn. The 1.x release pages remain with a
note. Version 2.0 replaces them; there is no further 1.x release.

## Installing

On Debian or Ubuntu:

```sh
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/breed007/Tessera/main/scripts/install.sh)"
```

The installer checks every download against the release's `checksums.txt`
before installing anything. Packages for amd64 and arm64 (`.deb`, `.rpm`,
`.apk`) and plain archives are attached below.
