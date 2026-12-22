# Bundled Apple model table

Every file in this directory is compiled into the binary, and each one is
optional. Deleting a file needs no code change.

| File | Without it |
|---|---|
| `apple_models.json` | An Apple device's mDNS `model=` identifier is not turned into a marketing name; the device is named from other evidence or stays generic. |

Where the file comes from, and the terms it is redistributed under, is in
`NOTICE.md` at the repository root. This README keeps the directory
embeddable when the table is removed.
