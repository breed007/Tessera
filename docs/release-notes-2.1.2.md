# Tessera 2.1.2

A maintenance release for 2.1.1. It changes no database schema and no
configuration, and installs over 2.1.1 in place.

## Fixes

### Command line

- **`tessera user reset-2fa` refuses a hard-linked database as root.** Run
  as root, the command switches to the account that owns the database file.
  If the file also had a second hard link, it could belong to an account
  other than the service's, and root would switch to that account. As root,
  the command now refuses a database file with more than one link; remove
  the extra link, or run the command as the owner
  (`sudo -u tessera tessera user reset-2fa ...`). Runs as the owner work as
  before.
- **Clearer messages when the database can't be opened or written.** When
  SQLite couldn't open the database file, or could read it but not write
  it, `tessera user reset-2fa` suggested running `tessera migrate`, which
  doesn't help. It now names the database path and says what to check:
  `storage.dsn`, that the data directory exists, and that the account
  running the command can read and write the file, the files beside it and
  the directory. `tessera migrate` and `tessera run` also name the path when
  SQLite can't open the database.

### User names

- **Emoji with a skin tone can be joined.** A name with a joined emoji whose
  first part has a skin tone, such as 🧑🏽‍🚀 or 👩🏽‍💻, was refused as
  holding an invisible character. It is now accepted. A joiner that does not
  sit between two emoji is still refused.
- **Subdivision flags are accepted.** Flags such as those of England and
  Scotland are written as a black flag followed by invisible tag characters
  that spell a short region code. These names were refused; a complete flag
  is now accepted. The tag characters must spell a code of two to seven
  lowercase letters and digits, so a flag can no longer hide a sentence,
  capitals or punctuation in a name; at most a few short codes fit within
  the 64-character limit. Tag characters anywhere else in a name are still
  refused.
- **New user names are limited to 64 characters.** A joined emoji or a flag
  counts as several. Existing longer names are kept and still sign in.

Names are compared with invisible characters removed, so two names that
differ only in a subdivision flag, or in whether two emoji are joined, count
as the same name.

## Checking reset-2fa on a host

After installing, with the service stopped:

```sh
sudo systemctl stop tessera
sudo tessera user reset-2fa -config /etc/tessera/config.yaml -user no-such-user
ls -l /var/lib/tessera/
sudo systemctl start tessera
```

The command should report that there is no account called "no-such-user",
without changing any account. The link count in the second column of
`ls -l` for `tessera.db` should be 1, the files should still be owned by the
`tessera` user, and the service should start.

## Upgrading

Install 2.1.2 over 2.1.1 the same way you installed 2.1.1. Nothing needs to
be migrated or reconfigured.
