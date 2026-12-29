# Security policy

## Reporting a vulnerability

**Use [GitHub's private vulnerability reporting](https://github.com/breed007/Tessera/security/advisories/new)** — the *Report a vulnerability* button under this repository's Security tab. It is enabled, and it keeps the report private until a fix exists.

Please do not open a public issue for a security problem.

There is no bounty program. This is a hobby project maintained by one person;
expect a considered reply rather than a fast one.

## What Tessera does on a network

Worth stating plainly, because it shapes what counts as a vulnerability here.

Tessera **observes and probes. It never writes to any device.** No
Wake-on-LAN, no configuration push, no DHCP writes. That is a design guarantee,
not a default (see [CONTRIBUTING.md](CONTRIBUTING.md)).

Its active probing is deliberately narrow:

- **TCP connect scans and ICMP echo** on an explicitly configured list of
  ports and subnets. No SYN scanning. ICMP uses an unprivileged datagram socket
  where the kernel allows it, and otherwise a raw ICMP socket under
  `CAP_NET_RAW`, which the systemd unit grants for that purpose only.
- **Unauthenticated reads** of endpoints devices already serve openly — an
  AirPlay `/info` plist, a Proxmox login page, an ESPHome event stream, an SNMP
  `sysDescr`.
- **Identity reads that send no credentials.** An SSH key exchange stopped
  once the server has sent and signed its host key, and a TLS handshake that
  reads a self-signed certificate to fingerprint it.
- **An NTLM negotiation that stops at the CHALLENGE.** Tessera sends a NEGOTIATE
  and reads the server's reply. It never sends an AUTHENTICATE and never
  transmits or tests a credential.
- **Rate-limited and scoped.** The prober refuses to start without an explicit
  subnet list.

Tessera is not a vulnerability scanner and does not attempt exploitation.

## Where the risk actually is

If you are looking for somewhere to start, these are the parts the maintainer
considers highest-risk:

| Area | Why |
|---|---|
| `internal/collector/active/ntlm.go` | Hand-rolled parsing of attacker-influenced binary data (NTLMSSP, SMB2, X.224/CredSSP framing). Bounds-safety here is load-bearing. |
| TLS with verification disabled | Three probes use `InsecureSkipVerify`: the Proxmox login-page read, the RDP transport, and the TLS identity probe, which reads the certificate to fingerprint it and never trusts it. Each is scoped to its probe and documented at the call site. The UniFi and Proxmox API clients also skip verification unless `verify_tls` is set, because both serve self-signed certificates by default. If skipped verification leaks into any other client, that is a bug worth reporting. |
| Other binary parsers | The passive sensor's packet parsers and the mDNS/SSDP/NetBIOS decoders consume untrusted input by definition. |
| The API and auth | Session cookies, bearer tokens, and the three-role RBAC model. |
| Stored secrets | Controller credentials and API keys are encrypted at rest; the master key lives in the environment or a `0600` file. |
| Two-step sign-in | The second step after the password (see below). A way to reach any route, or to get a session, with only the password for an account that has two-step sign-in, or for an administrator, is a bug worth reporting. |
| The data directory | `/var/lib/tessera` holds the database (password hashes, sessions, the inventory) and the master key. It is `0750` and owned by the service user; the database is created `0600`, whether `storage.dsn` is a plain path or a SQLite `file:` URI. A file in it that another local user can read is a bug worth reporting. An in-memory database (`:memory:`) has no data directory: each run keeps its setup token, self-signed certificate, uploaded icons and UniFi device list cache in a new `0700` directory under the system temporary directory, logs its path, and removes it at shutdown. Its master key is held in memory and never written. Tessera refuses to start in memory if the temporary directory is relative, or if it or any directory above it belongs to another user or is writable by others without the sticky bit, and it checks that the directory is still the one it made before each write. A crash or `kill -9` leaves the directory behind, never with the master key, but with the dead instance's setup token, any icons and device list cache, and, with `api.tls` on, the self-signed certificate and its private key (`tls/key.pem`, `0600`); under the packaged unit, systemd's private `/tmp` discards it. |

## Two-step sign-in

Since 2.1.0, an account can sign in with a password and then a six-digit code
from an authenticator app (RFC 6238 TOTP: HMAC-SHA-1, six digits, a 30-second
step), such as Microsoft Authenticator or Google Authenticator. It is required
for administrators and optional for operators and viewers. API tokens are not
affected.

How it is built:

- **No session before both steps.** A correct password for an account that
  needs a second step creates no session. The browser gets a challenge cookie
  (`tessera_signin`, HttpOnly, SameSite=Strict) that lasts five minutes,
  allows five attempts, and is accepted only by the second-step routes. An
  administrator session without two-step sign-in is refused even if one
  exists, and so is any session that did not pass the code step for an
  account that has two-step sign-in on (each session records whether it did,
  so one made by an older version against the same database is refused).
- **The secret is encrypted at rest** with the same master key as stored
  controller credentials (`secret.key` or `TESSERA_SECRET_KEY`, AES-256-GCM).
  It is shown once, while the app is being set up, and no API returns it
  afterward. It is never logged.
- **Each code works once.** The newest accepted time step is stored per
  account, and a code for that step or an earlier one is refused. Codes one
  step either side of the server's clock are accepted.
- **Recovery codes.** Ten single-use codes, 80 random bits each, are made when
  the app is set up and shown once. Only their SHA-256 is stored. They are
  deliberately not tied to `secret.key`, so they still work after a restore
  onto a server with another key.
- **Throttling.** Wrong codes count against the same lockout as wrong
  passwords, per connecting address and per account (in a table of its own,
  which address traffic cannot fill). Each attempt is counted before it is
  judged, so parallel requests get no more tries than one after another, and
  a full table drops its oldest entries rather than every lockout. A correct password does
  not clear the count while the code step is still to come.
- **Changes ask for the second factor.** Turning two-step sign-in on needs the
  password and the first code. Once it is on, moving it to a new app or
  turning it off (refused for administrators) needs a current code or a
  recovery code; the password alone is not enough, so a stolen password and
  an open session cannot remove the second step. New recovery codes need a
  current code from the app, not a recovery code. Turning it on or off, and a
  reset, sign the account out of its other sessions.
- **Role changes.** Promoting an account to administrator signs it out
  everywhere, and it sets up two-step sign-in at its next sign-in if it has
  not already. An administrator demoted to operator or viewer keeps two-step
  sign-in on, and can then turn it off under Your account.
- **The QR code is drawn on the server** and sent as inline SVG. The secret is
  never sent to another service, and the Content-Security-Policy is unchanged.

**Restoring onto another server.** A backup carries the encrypted secrets with
the rest of the database. Restored onto a server with a different `secret.key`,
they cannot be decrypted. Tessera never skips the second step because of that:
the account must sign in with a recovery code and then set up its app again,
and an account with no recovery code left is told to ask an administrator. The
start-up log counts the accounts affected. To avoid this, copy `secret.key`
with the backup.

**Locked out.** An administrator can reset another account's two-step sign-in
in **Settings → Users**. A sole administrator who has lost both the app and the
recovery codes can reset it on the host, as root or the `tessera` user:

```sh
sudo tessera user reset-2fa -config /etc/tessera/config.yaml -user <name>
```

It works with the service running, signs the account out everywhere, and the
administrator sets up a new app at the next sign-in. Whoever has the password
can then do that setup, so reset only an account whose owner you have
confirmed, and change the password too if it may be known to someone else.

A panic reachable from network input is a valid report even if it is not
otherwise exploitable — a collector that can be crashed by a crafted packet is a
denial of the inventory.

## Known limits

These are known and not treated as vulnerabilities for now.

- **Look-alike user names in one script.** User names are compared in
  NFKC with case folding, so full-width letters, ligatures, a no-break space
  and invisible fillers fold to the plain name. A new name is refused if it
  holds an invisible character or a space other than an ordinary space, or
  if it mixes scripts, such as Latin with Cyrillic. Two names that are each
  written in one script and only look alike, such as Latin "ada" and
  Cyrillic "ада", can still coexist. Only an administrator can add or rename
  users. Names saved by an earlier version are not checked again.
- **Event text is redacted by address, not by name.** For a viewer, event
  text has hidden addresses and hardware addresses replaced with "[hidden]".
  Host names are not matched, because a hidden device's name can be an
  ordinary word. Events about a hidden device are left out whole, so its
  name shows only if another device's event happens to mention it. Webhook
  messages go to the administrator's own endpoint and are sent as recorded.

## Out of scope

- Findings that require an attacker who already has admin access to the host.
- The fact that Tessera reports open ports on your network. That is the product.
- Reports that Tessera can scan a network it was configured to scan.
- Third-party data files bundled under `NOTICE.md` — report content problems as
  ordinary issues.

## Supported versions

The latest release only. This project has one maintainer and does not backport.

## A note on the bundled data

`NOTICE.md` records the source and license of every embedded data file. A
licensing question about one of them is not a security issue; open an ordinary
issue for it.
