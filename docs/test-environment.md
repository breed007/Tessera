# Test Environment

How Tessera builds are deployed and tested during 2.0 development. Every
build is tested on the LXC; Docker is a fallback, used only when the LXC
cannot do the job.

| Tier | Where | Role |
|---|---|---|
| **LAN (primary)** | One Linux LXC on the Proxmox host, reached as `tessera-test` | Every milestone's build is installed and tested here: discovery, API, UI, upgrades, abuse testing |
| **Local (fallback)** | Docker Desktop on the development Mac | Only when the LXC is unavailable, or a test would damage its state (destructive restore experiments, many throwaway instances at once) |

Host names, addresses, keys, controller credentials and API tokens are kept in
the maintainer's local configuration (`~/.ssh/config`, a local `.env` outside
the repository), never in this file or anywhere in the repository. Test data in
fixtures is redacted (`tessera fixture`); synthetic examples use RFC 5737
addresses.

The production homelab instance is not a test host. Nothing here deploys to it,
reads its database or uses its tokens.

---

## Why the LXC comes first

It is how Tessera is actually installed: a `.deb`, systemd, an unprivileged
container on the LAN. Testing there exercises the package, the service unit and
the postinstall script along with the code. And Docker Desktop runs containers
inside a Linux VM. A container there sits behind
the VM's network, not on the LAN, so it cannot do what Tessera's discovery is
for: ARP on the local segment, the passive sensor (DHCP, mDNS, ARP), and ICMP
and TCP probes that land on real devices from a real address. A local container
can still poll a controller over HTTPS and probe addresses it can route to, but
what it discovers is the view from inside a VM, and E2–E5 verification on that
view would prove nothing.

The local tier remains available for work that needs no network view and would
be awkward on a single long-lived host. Any test run there says so in its
report.

---

## Local tier (fallback): Docker Desktop

### Layout

```
~/Tessera-test/                 (outside the repository)
  .env                          tokens and controller credentials, chmod 600
  config.yaml                   test config, mounted read-only; sets
                                storage.dsn: /var/lib/tessera/tessera.db so the
                                database lands in the volume
  snapshots/                    database copies for tessera diff and upgrade tests
```

### Build and run a branch

From the repository root:

```bash
docker build --build-arg VERSION=$(git rev-parse --short HEAD) -t tessera:test .
# VERSION only labels the build in the footer; the compiled release decides
# which databases it runs.
```

```bash
docker run -d --name tessera-test -p 127.0.0.1:10404:10404 \
  -v tessera-test-data:/var/lib/tessera \
  -v ~/Tessera-test/config.yaml:/etc/tessera/config.yaml:ro \
  tessera:test
```

The port is bound to `127.0.0.1` on purpose: a test build with a fresh setup
token should not be reachable from the LAN.

### Replace with a new build, keeping the data

```bash
docker rm -f tessera-test
```

Then run the `docker run` command above with the new image. The named volume
keeps the database, so this is also the upgrade test.

### Start clean

```bash
docker rm -f tessera-test && docker volume rm tessera-test-data
```

### Reach the database and logs

The image is distroless — no shell, no `sqlite3` — so inspection is from outside
the container:

```bash
docker logs -f tessera-test
```

```bash
docker cp tessera-test:/var/lib/tessera/tessera.db ~/Tessera-test/snapshots/$(date +%Y%m%d-%H%M).db
```

Copy, then inspect the copy (`sqlite3`, `tessera diff -db`). Never open the live
file inside the volume while the daemon is running.

### Upgrade test from 1.1.2

No release image is published, so build 1.1.2 from its tag in a scratch
worktree:

```bash
git worktree add /tmp/tessera-112 v1.1.2 && docker build --build-arg VERSION=1.1.2 -t tessera:1.1.2 /tmp/tessera-112 && git worktree remove /tmp/tessera-112
```

Run it on its own volume, seed it (setup, a scope, a few curations), stop it,
then start the branch build on the same volume and check that migrations run
and curations survive.

---

## LAN tier (primary): `tessera-test` LXC

One unprivileged Debian or Ubuntu LXC on the Proxmox host, created with
`scripts/proxmox-ct.sh`, on the same network as the controller, with routes to
every VLAN Tessera should scan, including the network that hosts the UniFi
honeypot.

- Builds are installed from the `.deb` that `goreleaser` produces for the branch
  (`make snapshot`), copied over SSH and installed with `apt install ./…deb`.
- The UniFi poller uses a dedicated read-only controller account, not the
  production instance's.
- `CAP_NET_RAW` for ICMP; the passive sensor is enabled in a `-tags pcap` build
  when a milestone needs it.
- Dev and QA reach it as a non-root test user over SSH with a dedicated key
  (password login is not used), with passwordless `sudo` for installing and
  removing builds. The account's name and the key live in the maintainer's
  `~/.ssh/config`. Root itself is reached only through `sudo`.
- `sqlite3` is installed. Read the database through a copy
  (`sqlite3 /var/lib/tessera/tessera.db ".backup /tmp/qa.db"`), never by writing
  to the live file.

A baseline 1.1.2 install runs first, so each milestone's build has something to
be diffed against and upgraded from.

### Working on a copy of the database

A copy carries the instance's stored settings, and stored settings override
the config file: opened as it is, a copy scans the same ranges, polls the same
controller and calls the same webhook as the live instance, on the live port.
So every copy is neutralized first, before any Tessera binary opens it, with
no exceptions:

```bash
sudo sqlite3 /var/lib/tessera/tessera.db ".backup /root/scratch/copy.db"
sudo ./neutralize-db -db /root/scratch/copy.db        # go build ./tools/qa/neutralize-db
```

`neutralize-db` sets the listen address to 127.0.0.1 on a port other than
10404, turns off every collector, scan technique, alert and the UniFi device
list download, empties the scan ranges and the controller, Proxmox and DNS
addresses, and deletes every stored credential, the webhook URL, every API
token and every session. It also clears every account's two-step sign-in
(authenticator keys and recovery codes), so administrators on the copy set up
a sandbox authenticator at their first sign-in. It then prints a verification summary (key names and
counts, never values) and exits non-zero if anything that could send traffic
is still on; `-check` verifies a copy without changing it. It refuses a path in
`/var/lib/tessera`.

Then open the copy only with a scratch `-config`: a scratch data directory
holding the copy, `127.0.0.1` on a port other than 10404, and every source
off (`configs/demo.yaml` with `dsn` and `listen_addr` changed is a good start).
Delete copies when done.

### What only this tier can verify

| Milestone | Check |
|---|---|
| E2 | Excluded IP, CIDR, MAC and FQDN targets receive no packets: capture on the LXC with `tcpdump` during a full sweep and count |
| E3 | No security detection against `tessera-test` appears in the controller's System Log across 24 hours of sweeps; the honeypot capture fixture is taken here |
| E4 | SSH host-key and TLS fingerprints match `ssh-keygen -lf` and `openssl x509 -fingerprint` on live hosts |
| E1, E4, E5 | `tessera diff` of this instance's database, read host by host before merge |
| R2 | The release candidate runs here for seven days |

Before E3 is built, the honeypot address is added as a manual `no-probe`
exclusion — or, on builds that predate E2, the honeypot's network is left out of
the LXC's scopes — so testing does not itself trip the gateway.

---

## Wes's access, summarized

| Need | Local | LAN |
|---|---|---|
| Deploy a build | `docker build` / `docker run` | `scp` the `.deb`, `sudo apt install` |
| Logs | `docker logs` | `journalctl -u tessera` |
| Database | `docker cp` a copy | `sqlite3 .backup` a copy, or `scp` it |
| API | viewer and operator tokens in `~/Tessera-test/.env` | same, separate tokens |
| Restart | `docker restart tessera-test` | `sudo systemctl restart tessera` |
