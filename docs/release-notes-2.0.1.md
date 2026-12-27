# Tessera 2.0.1

A maintenance release for 2.0.0. It changes no database schema and no
configuration, and installs over 2.0.0 in place.

## Fixes

### Discovery and alerts

- **The offline-hold log follows the devices it holds.** When one held device
  came back and another was held in the same evaluation, the count stayed the
  same and nothing was logged. The log now notes any change in which devices
  are held. It is still quiet while the hold stays the same.
- **A sweep stopped by shutdown is no longer logged as complete.** It is
  logged as canceled, with the number of addresses it reached and the live
  count up to that point. As before, a canceled sweep is not counted as a
  finished cycle, so the collapse warning never compares against a partial
  sweep.

### Honeypots and the UniFi device list

- **Zoned honeypot addresses.** A decoy address the controller lists with an
  interface zone (such as `fe80::5%eth0`) is excluded under the plain address,
  the one Tessera sees on the network. An exclusion that 2.0.0 stored with the
  zone still applies and is replaced on the next controller poll.
- **Port counts for patch panels.** Products in Ubiquiti's device list that
  give their ports only as a list of port kinds now get a port count. A list
  in some other shape is ignored as before.
- **Proxy support for the device-list download.** The download uses the
  standard `HTTPS_PROXY` and `NO_PROXY` environment variables. It still
  refuses to connect to private or local addresses, except for the proxy
  those variables name, and still checks static.ui.com's certificate through
  the proxy.

### Storage, backup and restore

- **Database paths with options.** A database path followed by options (for
  example `tessera.db?_pragma=busy_timeout(5000)`) no longer leaves an empty
  file with that literal name. Owner-only permissions now apply to the real
  database, and backup and restore work on it. Before this release, a restore
  on such an install did not replace the live database.
- **Files kept beside the database are owner-only.** The copy a restore sets
  aside (`tessera.db.prev`) and a staged restore are now made unreadable to
  other local users when Tessera opens the database. Until now only the Debian
  package's install script did this, so Docker and manual installs kept them
  readable.
- **Fewer false refusals on restore.** Some backups whose schema had been
  edited by hand without changing its meaning were refused as a schema
  Tessera did not create. Restore now accepts spacing around parentheses and
  commas, comments that contain quote characters, and keywords, type names
  and collation names in lowercase. Some harmless edits are still refused: a
  change of case or spacing inside a `DEFAULT` expression, a change in the
  case of a column name, and quotes added around a bare name. Every table,
  column, key and index, and all quoted text, is still checked exactly.

### Hidden devices

- **A hidden address is hidden from the moment its exclusion exists.** Before,
  a viewer could see a newly hidden address, such as a honeypot the UniFi
  controller had just reported, in the exclusions list, the change history and
  the observations for up to one reconcile (about 30 seconds). Hiding now
  applies to every hidden address, hardware address and host name target, and
  to addresses inside a hidden range, even before a device turns up there.
- **Operators see the same thing.** Operators who read without asking for
  hidden devices now also stop seeing a hidden address as soon as the
  exclusion exists. Ask for hidden devices to see it.
- **Known gap.** For up to one reconcile, a viewer can still see the hardware
  address and host name a brand-new device reports at a hidden address (not
  the address itself). This is a smaller form of the old gap and is scheduled
  for the next release.

### API

- **`/api` answers like the rest of the API.** The bare `/api` path redirected
  to `/api/` before answering. It now answers directly and uncached: "not
  signed in" without a session, and the JSON "not found" error with one.
- **API stability statement.** The API description now says that `/api/v1` is
  stable across the 1.x and 2.x lines. It said 1.x only.

### Interface

- **Reserved tiles for unidentified devices carry the dot.** Reserved tiles in
  the "not yet identified" family showed only an outline, whose color is hard
  to tell from two other families with red-green color blindness. They now
  carry the same center dot as the filled tiles. The accessibility audit now
  checks reserved tiles too.
- **Square tiles on the component sheet.** On phones and touch screens, the
  sample tiles on the component sheet (`#design`) stretched to 24 by 44
  pixels. They stay square now.
- **Expired sign-ins reset the appearance.** When a session ended on the
  server (it expired, or was signed out elsewhere), the sign-in page kept the
  previous account's theme. It now returns to the System default, as it does
  after signing out. A theme chosen on the sign-in page itself is kept.
- **Clearer exclusion notes on the device panel.** An exclusion's note read
  "Set by an operator on 00:00:5e:00:53:05: Lab storage.", where the target
  looked like a date and ran into the reason. It now reads "Set by an operator
  for 00:00:5e:00:53:05. Reason: Lab storage."

## Notices

- `NOTICE.md` now lists the small table of MAC vendor prefixes built into
  Tessera. It is written for Tessera from the IEEE's public registry
  assignments and includes no third-party file.

## Upgrading

Install 2.0.1 over 2.0.0 the same way you installed 2.0.0. Nothing needs to
be migrated or reconfigured.
