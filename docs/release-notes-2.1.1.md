# Tessera 2.1.1

A maintenance release for 2.1.0. It changes no database schema and no
configuration, and installs over 2.1.0 in place.

## Fixes

### Hidden devices

- **A hidden device's new address no longer slips into a viewer's
  observations.** A viewer's read of the observations works out what to hide,
  then reads the log. A collector writing in between, such as a hidden
  device's first rows at a new address, could be shown in that one read. The
  read now stops at the last row it had seen when it started; newer rows
  appear on the next read, hidden.
- **New devices at a hidden host name are hidden right away.** A device seen
  with a host name that a hidden host-name exclusion names (for example
  `cam.example.com`) is hidden from viewers before the next reconcile, and so
  are the addresses it holds. Case and a trailing dot don't matter; a bare
  first label such as `cam` doesn't match. After the reconcile, the
  addresses the name resolves to decide, as before.
- **Event text no longer names hidden addresses for viewers.** A visible
  device's event could include a hidden address, such as "Offline: name
  (address)" or "New device: name (address)". For viewers, the events list,
  the changes view and its pages now show "[hidden]" in place of hidden
  addresses, hardware addresses and the hidden devices' host names.
  Operators and administrators see the text as recorded. Webhook messages
  are not changed: they go to the endpoint an administrator set up.
- **Viewer reads with many hidden devices.** With about 8,000 hidden devices
  or more, a viewer's reads of the observations, events and exclusions could
  fail on SQLite's limit of 32,766 query parameters. The lists of hidden
  devices are now passed in a single parameter, so the number no longer
  matters.

### User names and sign-in

- **Look-alike user names.** Names are now compared in Unicode NFKC with
  case folding, with invisible code points ignored. Full-width letters
  ("ａｄａ"), ligatures ("ﬁnn"), a no-break space inside a name and the
  Hangul filler U+3164 now count as the plain name, both when checking
  whether a name is taken and when signing in. Stored names are not changed.
- **New names that only look like another are refused.** A new name, or a
  new name given in a rename, is refused if it contains an invisible
  character (such as U+3164) or a space other than an ordinary space, or if
  it mixes scripts, such as Latin letters with Cyrillic ones. Names that
  combine Latin with Chinese, Japanese or Korean script, as is common, are
  accepted. Existing names are not checked again. Look-alike names that are
  each written in one script can still coexist; see Known limits in
  SECURITY.md.
- **Sign-in no longer reveals a shared name before the password.** If a name
  matches several accounts made by an earlier version only by case or
  Unicode form, the password is now checked against each of them. The one
  account it is right for signs in, and a wrong password gets the usual
  "invalid username or password". The message about the name matching more
  than one account appears only when the password is right for more than
  one; that case is still recorded in the audit log. Every sign-in takes the
  same number of password checks, so the time it takes doesn't reveal such
  a pair either.

### Command line

- **`tessera user reset-2fa` hands every database file back.** Run as root
  with the service stopped, an error after the database was opened could
  leave `tessera.db-wal` and `tessera.db-shm` owned by root, which the
  service then couldn't open. Ownership is now restored on every way out,
  after the database is closed, including a `-journal` file. A database path
  followed by options (`tessera.db?_pragma=...`) is also accepted; before,
  the command said there was no database.

## Checking reset-2fa on a host

After installing, with the service stopped:

```sh
sudo systemctl stop tessera
sudo tessera user reset-2fa -config /etc/tessera/config.yaml -user <name>
sudo tessera user reset-2fa -config /etc/tessera/config.yaml -user no-such-user
ls -l /var/lib/tessera/
sudo systemctl start tessera
```

`tessera.db`, and any `-wal`, `-shm` or `-journal` file beside it, should
still be owned by the `tessera` user after both commands, and the service
should start.

## Upgrading

Install 2.1.1 over 2.1.0 the same way you installed 2.1.0. Nothing needs to
be migrated or reconfigured.
