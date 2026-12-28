# Tessera 2.1.3

A maintenance release for 2.1.2. It changes no database schema and no
configuration, and installs over 2.1.2 in place.

## Fixes

### Setup

- **`tessera setup` checks the admin name.** Setup wrote any admin name it
  was given, and a name the daemon refuses, such as one longer than 64
  characters, stopped the first start instead. Setup now applies the rules
  every new user name gets and gives the same message. Run interactively,
  it asks for the name again.
- **Admin names that YAML reads differently are written quoted.** Setup wrote
  the admin name into the config file as it was typed. A name starting with
  `#` was read back as a comment, so the install started with no admin, and
  a name such as `ops: east` made the config fail to load. The admin name,
  the interface names and the UniFi URL are now quoted wherever YAML needs
  it.
- **A piped password is read.** When the answers to an interactive setup
  came from a pipe rather than a terminal, the admin password line was lost
  and setup stopped, saying a password is required. It is now read in order
  with the other answers.

### Database location

- **A `file:` URI in `storage.dsn` works with `tessera run` and
  `tessera migrate`.** SQLite accepts `file:/var/lib/tessera/tessera.db`
  and `file:///var/lib/tessera/tessera.db` as well as a plain path. With
  such a URI, the daemon and `tessera migrate` looked for the data directory under
  a path starting with `file:`, so they could not lock it and would not
  start. They now find the directory the same way `tessera user reset-2fa`
  does. The secret key, backups, restores, the saved listen address and
  `tessera fixture` use the same rule. A relative path, with or without
  `file:`, is relative to the directory Tessera is started in, as SQLite
  reads it.
- **A database opened through a `file:` URI is private.** A database named
  by a plain path is created readable only by its owner, and other users'
  access is removed from an existing one. A database named by a `file:` URI
  was left as SQLite made it. It now gets the same treatment, unless the URI
  opens it read-only.
- **Messages name the database file, not the whole DSN.** When SQLite
  couldn't open a database named by a `file:` URI, the message repeated the
  URI's query (`?mode=…&_pragma=…`). It now names only the file.
- **An in-memory database takes no lock.** With `storage.dsn: ":memory:"`,
  the daemon and `tessera migrate` locked the directory they were started
  in. Nothing is kept on disk, so they now take no lock.

### User names

- **Subdivision flags must spell a real subdivision code.** 2.1.2 accepted
  a flag whose tag characters spelled any two to seven lowercase letters and
  digits. A subdivision code is a two-letter region followed by one to four
  letters or digits, such as `gbeng` for England or `usca` for California,
  so a new name's flag must now have that shape: three to six tag
  characters, the first two of them letters. Names saved by 2.1.2 are kept
  and still sign in, and a new name that differs from one of them only in
  its flag still counts as the same name.

## Upgrading

Install 2.1.3 over 2.1.2 the same way you installed 2.1.2. Nothing needs to
be migrated or reconfigured.
