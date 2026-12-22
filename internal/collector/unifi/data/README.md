# Bundled UniFi lookup tables

Every file in this directory is compiled into the binary, and each one is
optional. Deleting a file needs no code change: the table it held is empty,
the poller keeps working, and the names it supplied come from other sources
or stay generic.

| File | Without it |
|---|---|
| `fingerprint_devices.json` | A client's UniFi `dev_id` is not turned into a model name. |
| `unifi_models.json` | UniFi gear shows a class from the controller's `type` (access point, switch, gateway), not its product name. |
| `unifi_ports.json` | The port map draws only the ports the controller reports, not empty ones. |

Where each file comes from, and the terms it is redistributed under, is in
`NOTICE.md` at the repository root. This README keeps the directory
embeddable when every table is removed.
