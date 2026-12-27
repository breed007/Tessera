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
| The data directory | `/var/lib/tessera` holds the database (password hashes, sessions, the inventory) and the master key. It is `0750` and owned by the service user; the database is created `0600`. A file in it that another local user can read is a bug worth reporting. |

A panic reachable from network input is a valid report even if it is not
otherwise exploitable — a collector that can be crashed by a crafted packet is a
denial of the inventory.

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
