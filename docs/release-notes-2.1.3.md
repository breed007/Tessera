# Tessera 2.1.3

A maintenance release for 2.1.2. It installs over 2.1.2 in place and
changes no configuration. It adds two migrations: 0034, a data cleanup
that removes rows left orphaned while foreign keys were off (see Database
location), and 0035, which adds a one-row table recording the oldest
version that can run the database (see Upgrades and downgrades). Neither
changes a table 2.1.2 uses, so 2.1.2 still runs the database.

## Fixes

### Setup

- **`tessera setup` checks the admin name.** Setup wrote any admin name it
  was given, and a name the daemon refuses, such as one longer than 64
  characters, stopped the first start instead. Setup now applies the rules
  every new user name gets and gives the same message. At a terminal, it
  asks for the name again.
- **Setup checks its other answers too.** The probe subnets must be network
  prefixes such as `192.0.2.0/24`, separated by commas if there are
  several; anything else, including a trailing comment, used to be written
  into the config as typed. The API port must be from 1 to 65535, `-bind`
  must be `local` or `lan`, and the interface names and the UniFi URL
  cannot contain control characters. At a terminal, setup asks again. From
  flags or piped input, it stops with an error and writes nothing. Errors
  name the question, never the answer.
- **Admin names that YAML reads differently are written quoted.** Setup
  wrote the admin name into the config file as it was typed. A name starting with
  `#` was read back as a comment, so the install started with no admin, and
  a name such as `ops: east` made the config fail to load. The admin name,
  the interface names and the UniFi URL are now quoted wherever YAML needs
  it.
- **A piped password is read.** When the answers to an interactive setup
  came from a pipe rather than a terminal, the admin password line was lost
  and setup stopped, saying a password is required. It is now read in order
  with the other answers. A refused answer in piped input stops setup rather
  than reading the next line as a second try, which would shift every later
  answer by one.

### Database location

- **A `file:` URI in `storage.dsn` works with `tessera run` and
  `tessera migrate`.** SQLite accepts `file:/var/lib/tessera/tessera.db`
  and `file:///var/lib/tessera/tessera.db` as well as a plain path. With an
  absolute URI, or a relative one naming a subdirectory such as
  `file:data/tessera.db`, the daemon and `tessera migrate` looked for the
  data directory under a path starting with `file:`, so they could not lock
  it and would not start. (A URI naming a file in the working directory,
  such as `file:tessera.db`, worked.) They now find the directory the same
  way `tessera user reset-2fa` does. The secret key, backups, restores,
  the saved listen address and `tessera fixture` use the same rule. A
  relative path, with or without `file:`, is relative to the directory
  Tessera is started in, as SQLite reads it.
- **`file:` URIs that SQLite reads differently are refused.** A URI with a
  `#` fragment, a `%` not followed by two hex digits, an escaped NUL, or
  `mode=` or `vfs=` given twice or with no value could lock one directory
  while SQLite opened a file somewhere else, or not at all. Tessera now
  refuses such a `storage.dsn` before it creates or locks anything, with a
  message that says what to change and does not repeat the DSN. Valid
  escapes such as `%20` resolve as SQLite resolves them. See Upgrading.
- **A database opened through a `file:` URI is private.** A database named
  by a plain path is created readable only by its owner, and other users'
  access is removed from an existing one. A database named by a `file:` URI
  was left as SQLite made it. It now gets the same treatment, unless the URI
  opens it read-only.
- **Messages and logs name the database file, not the whole DSN.** When
  SQLite couldn't open a database named by a `file:` URI, the message
  repeated the URI's query (`?mode=…&_pragma=…`). It now names only the
  file. The startup and `tessera migrate` log lines also name the file
  instead of logging the DSN with its query. For an in-memory database,
  Settings > About shows "in memory", and `tessera user reset-2fa` and
  `tessera fixture` say they need a database file; none of them repeats the
  DSN.
- **Database settings hold on every connection.** Tessera turned on
  foreign keys, its synchronous setting and a five-second busy timeout
  once, on the first database connection. When that connection was
  replaced, as happens after a query is interrupted, the new one ran
  without them. The busy timeout was also set after the switch to WAL
  mode, so that first statement could fail at once with "database is
  locked" if another connection held the lock. All three now go with
  every connection, busy timeout first. A `storage.dsn` that sets its own
  busy timeout (`?_pragma=busy_timeout(…)`) keeps it. Foreign keys and
  the synchronous setting are Tessera's, as they always were.
- **Rows orphaned while foreign keys were off are cleaned up.** On a
  connection without foreign keys, deleting a user left the rows that
  belonged to it: the user's recovery codes, display preferences and the
  marker for which changes they had seen. Migration 0034 runs once, on the first
  start of 2.1.3 or on `tessera migrate`. It finds every row whose parent
  is gone, using SQLite's own foreign key check, and does what SQLite would
  have done had foreign keys been on: rows whose constraint says
  `ON DELETE CASCADE` are deleted, together with anything that depends on
  them, and references whose constraint says `ON DELETE SET NULL`, such
  as an address's device or subnet, are cleared. Every other row is left
  exactly as it was, and a database with nothing orphaned is not changed.
  The start-up log (and the output of `tessera migrate`) gives the number
  of rows repaired per table, never their contents. User IDs are never
  reused, so an orphaned row was never attached to a newer account.

  The repair is all or nothing: it runs in the migration's transaction,
  and an error other than a constraint refusing one row (a full disk, a
  read-only database) stops it, undoes all of it and leaves 0034
  unapplied, to run again at the next start.
- **A backup with orphaned rows restores.** Restoring a 2.1.2 backup that
  held such rows was refused as "damaged (it fails SQLite's integrity
  check)", although the integrity check passed: the foreign key check ran
  on the upload, before migration 0034 could repair it. Now the upload is
  checked for integrity, the staged copy is migrated and repaired at the
  restart (the log says what was repaired), and only then are foreign
  keys checked. A reference the repair cannot remove is reported as such,
  naming the tables, never as an integrity failure.
- **An in-memory database takes no lock.** With `storage.dsn: ":memory:"`,
  the daemon and `tessera migrate` locked the directory they were started
  in. Nothing is kept on disk, so they now take no lock. Backup and restore
  report that they are unavailable for an in-memory database rather than
  working on files named after the DSN in that directory.
- **An in-memory database keeps nothing in the working directory.** It
  still wrote `secret.key`, and with `api.require_setup_token` the
  `setup-token` file, into the directory Tessera was started in. Started
  in `/` or a home directory, that left a secret behind, and where the
  service user could not write there, the daemon stopped with
  `mkdir .: permission denied`. Now the master key for an in-memory run is
  generated at startup and never written (or comes from
  `TESSERA_SECRET_KEY`), since what it encrypts disappears with the
  database. The setup token, a self-signed certificate and uploaded icons
  go in a new directory under the system temporary directory that only the
  service user can read. The startup log gives its path, and it is removed
  at shutdown. The UniFi device list is cached there too; with that option
  off, an in-memory run used to delete any `unifi-device-list.json` in the
  working directory.

  The temporary directory (`TMPDIR`, or `/tmp`) must be an absolute path.
  It and every directory above it must be owned by the service user or
  root, and either writable only by the owner or sticky like `/tmp`.
  Otherwise another user could swap the private directory for one of
  their own, so Tessera refuses to start and says to
  set `TMPDIR` to a private directory. Before each write and before the
  removal at shutdown, it also checks that the directory is still the one
  it made. A crash or `kill -9` leaves the directory behind. It never
  holds the master key. It holds the setup token, which is useless once
  that instance has stopped, and whatever else the run saved: uploaded
  icons, the device list, and with `api.tls` on, the self-signed
  certificate and its private key (`tls/key.pem`, readable only by the
  service user). The
  packaged service uses a private `/tmp` that systemd discards when the
  service stops. Tessera does not clean up leftovers at startup: in-memory
  runs take no lock, so it could not tell a leftover from a directory
  another running instance is using.

### Secret key

- **A `secret.key` Tessera cannot use is never replaced.** If the master
  key file could not be read, or was empty or held only spaces, Tessera
  generated a new key and wrote it over the file. A permissions mistake
  followed by a restart destroyed the original key, and every stored
  controller credential and authenticator key became unreadable. With
  mode `000` the error said only that the key could not be written, which
  hid the failed read. Now a key is generated only when nothing at all
  exists at that name. A file that cannot be read stops the start with a
  message naming the file and the read error (status 1, retried, since
  permissions can be fixed). So does a symbolic link to a file that does
  not exist, which may point into a mount that is not up yet; the message
  names the link's target, and no key is created through the link. An
  empty or invalid file, a directory, a FIFO or another special file, or a
  symbolic link loop is refused with status 78 and a message naming the
  file. Either way the file is left alone. To recover, restore
  `secret.key` from a backup or set `TESSERA_SECRET_KEY` to the key.

  An empty or invalid file may only be half written, for example by a
  secrets mount that is still coming up or a script writing the key in
  place. Tessera reads it again after a second. If it changed, or its
  modification time is less than five seconds before the current time,
  the start fails with status 1 and a message saying the file appears to
  be still being written, and the service tries again. Only a bad file
  that stays the same is refused. A modification time in the future, as
  on a file restored from a host whose clock ran ahead, counts as stable.
- **A new `secret.key` is written safely.** Tessera creates it only while
  it holds the data directory lock, so two starts cannot each write their
  own key. The key is written to a temporary file in the data directory
  (`.secret.key-` followed by digits, mode `0600`), synced to disk, and
  renamed to `secret.key`, and the directory is synced. A crash can no
  longer leave an empty or partial key. A temporary file left by a crash
  is removed at the next start, whether that start uses `secret.key` or
  `TESSERA_SECRET_KEY`; only regular files with exactly that kind of name
  are touched, and symbolic links are never followed. The data
  directory needs a file system that supports locking (as before) and
  rename; hard links are not needed, so FAT32 and exFAT work.

### API

- **A stop during startup is clean.** A shutdown signal that arrived
  while Tessera was still starting, for example during database
  migrations, ended it with status 1 and a "context canceled" error, so
  systemd recorded a failure. It now stops with status 0. Each migration
  is a transaction, so an interrupted run leaves the database at the last
  migration that finished, and the next start applies the rest.
- **The daemon stops when its API server fails.** If the API server
  stopped after startup, the daemon logged `api server stopped with error`
  and kept running with nothing to connect to until it got a signal, then
  exited with status 0. It now shuts down and exits with status 1, so
  systemd restarts it and `systemctl status` shows the failure.
- **Refused configurations stop the restart loop.** A start refused for
  its configuration exited with status 1, so the packaged service retried
  it every three seconds forever. A refusal that no retry can fix, because
  the configuration itself is wrong, now exits with status 78, which the
  service does not restart on, the same as a data directory or port
  already in use. These are:

  - for an in-memory database, a `TMPDIR` that is relative, is a file, is
    a symbolic link loop, passes through a file, or has an unsafe mode or
    owner on it or a directory above it;
  - a `storage.dsn` that is refused or names an unsupported driver;
  - a malformed `TESSERA_SECRET_KEY`, or a `secret.key` that is empty,
    does not hold a valid key, is a directory, FIFO or other special file,
    or is a symbolic link loop (the message names the file);
  - a config file that does not parse or validate, or a `-config` path
    that is a directory (for every command, `demo` and `fixture`
    included);
  - a database migration that SQLite rejects as SQL or schema (for
    example a column that already exists), which retrying would only
    repeat;
  - a database file that SQLite reports damaged or not a database, at
    open or during a migration. The message says how to put a good copy
    back;
  - a missing database file while `tessera.db.prev` or a restore journal
    is there, or a restore journal that cannot be read;
  - a database that records a newer oldest-reader version than this one. A full disk, a read-only or busy database or an I/O error
    during a migration still exits with status 1 and is retried.

  `systemctl status tessera` and the journal give the reason. Fix it, then
  run `systemctl restart tessera`.

  Problems that depend on the state of files still exit with status 1, so
  the service keeps retrying while a mount comes up or a certificate is
  renewed. These are a config file, TLS certificate or key, `secret.key`
  or `TMPDIR` that is missing or cannot be read (a missing `secret.key` is
  still created on first start), a `secret.key` that is a symbolic link to
  nothing, and a certificate and key that do not match.

  `tessera migrate`, `tessera user reset-2fa` and `tessera fixture` follow
  the same rule.
  For `migrate`, a config file that does not parse or validate, or a
  refused `storage.dsn`, now exits with status 78 instead of 1. A missing
  config file exits with status 1 from `tessera run` as well as
  `migrate`. `reset-2fa` and `fixture` now exit with status 78 for a
  refused or in-memory `storage.dsn` or an unsupported driver.
- **Your certificate and key are checked at startup.** With `api.tls` on,
  a `tls_cert_file` or `tls_key_file` that is missing, unreadable or not a
  matching pair failed only once the API tried to serve. Tessera now loads
  them before it starts anything and stops with a message naming the
  setting, with status 1 so the service tries again.
- **A warning when only one of the two is set.** With `api.tls` on and
  only one of `tls_cert_file` and `tls_key_file` set, Tessera served its
  self-signed certificate without saying so. It still does, and now logs a
  warning at startup that names the setting that is set, the one that is
  missing, and says the self-signed certificate is in use. A value of only
  spaces counts as not set.

### User names

- **Subdivision flags must spell a real subdivision code.** 2.1.2 accepted
  a flag whose tag characters spelled any two to seven lowercase letters and
  digits. A subdivision code is a two-letter region followed by one to four
  letters or digits, such as `gbeng` for England or `usca` for California,
  so a new name's flag must now have that shape: three to six tag
  characters, the first two of them letters. Names saved by 2.1.2 are kept
  and still sign in, and a new name that differs from one of them only in
  its flag still counts as the same name.

### Backup and restore

- **A restore says whether it worked.** A restore is applied as Tessera
  restarts, so the page that sent the file used to reload onto the old data
  with no word of what happened, and the reason went only to the service
  log. Tessera now records the outcome of each attempt beside the database,
  in `tessera.db.restore-status.json` (readable by the service user only,
  with no secrets in it), and **Settings → Backup and restore** shows it
  after the reload: done, not applied, or waiting to try again, with the
  cause and what to do next. A waiting restore can be canceled there. When
  the disk is too full to save the outcome, Settings still shows it, says
  it could not be saved, and keeps showing it until Tessera restarts. If
  the waiting file is removed by hand, Settings says nothing is waiting
  any more.
- **A full disk no longer throws the upload away.** A restore that failed
  at the restart deleted the uploaded file whatever the cause, so a full
  disk or a data directory the service could not write meant uploading
  the backup again. Now only a cause in the file itself (damaged, not a
  database, made by a newer version, tables Tessera does not create, or
  references it cannot repair) deletes it. For a cause that can clear up,
  such as disk space, permissions, a read-only or busy disk, or an I/O
  error, the file is kept and tried again at each start. Every start
  still comes up on the current data, so a restore that keeps failing
  never keeps Tessera down.
- **The reason names the cause, and a full disk says how much space is
  needed.** The log said a restore "does not accept this version's
  schema" for any failure while the backup was brought up to date, a full
  disk included. The log and Settings now name the cause. Applying a
  restore needs free space of about the backup's size again, for the
  update's write-ahead log and the copies a rebuild makes, and a full disk
  says how much that is and how much is free.
- **An upload that cannot be applied is refused at once.** An upload
  declaring more than the 2 GB limit is refused with status 413 before any
  of it is read; it used to be read up to the limit first. One the disk
  has no room to save and then apply (about twice the backup's size) is
  refused with status 507 and the figures, before it is saved when its
  size is declared and right after otherwise, instead of being accepted
  and failing at the restart. A full disk during the upload is also 507,
  in place of "upload too large or unreadable". A partial upload is
  removed on any error, and at the next start if Tessera stopped during
  one. Tessera's own temporary files now have hidden names starting
  `.tessera-tmp-`, and the start removes only those, and only ones older
  than the process, so a downloaded backup copied into the data directory
  (`tessera-backup-<date>.db`) is never touched. Partial uploads left by
  2.1.2 and earlier, named exactly `tessera-restore-<digits>.upload`, are
  removed the same way.
- **A crash during a restore no longer loses the live data.** A restore
  moves the live database to `tessera.db.prev` and the backup to
  `tessera.db`. A crash between those steps left no `tessera.db`, and the
  next start deleted `tessera.db.prev`, the only copy of the live data, or
  started on a new empty database. The swap now records each step in a
  journal (`tessera.db.restore-journal`) written to disk before the step,
  and every start, and `tessera migrate`, finishes or undoes an
  interrupted swap before it opens the database, so the status always
  matches what happened. Tessera never creates an empty database while
  `tessera.db.prev` or a journal is there. When `tessera.db` is missing
  and nothing shows a restore was interrupted (for example, it was
  deleted to start fresh), Tessera does not bring `tessera.db.prev` back
  on its own: it stops with exit status 78 and says how to do either. A
  restore an interrupted start applied without recording it is reported
  as done, with a note that the time is when Tessera noticed. If the copy
  a restore replaced is no longer there (for example after putting it
  back by hand), Settings no longer says the data is what the backup
  held. A `-wal` or `-shm` that belongs to no database is
  moved aside as `tessera.db.orphan-<time>-wal`, never deleted.
- **A restore never takes the old database's log with it.** SQLite finds
  a database's write-ahead log (`tessera.db-wal`) by name. Tessera now
  folds the live database's log into it before setting it aside as
  `tessera.db.prev`, moves any log that remains along with it, and puts
  the restored file in place only when no log is left under the live name.
  If a log cannot be moved, the swap is undone and tried again at the next
  start.
- **A damaged database says how to recover.** When SQLite reports the
  database damaged or not a database at all, `tessera run` and
  `tessera migrate` still stop with exit status 78, and the message now
  adds the next step: stop Tessera, move `tessera.db` aside together with
  its `-wal` and `-shm`, and put a good copy in place on its own, naming
  `tessera.db.prev` (the database the last restore replaced) when it
  exists. Leaving the damaged file's `-wal` behind would replay its
  changes onto the good copy. A file that is not a database at all used
  to stop the start with exit status 1, so systemd restarted it over and
  over; it is now status 78 too. The README's "Recovering a damaged
  database" has the commands, which run as root as given and also apply
  when putting back a pre-upgrade backup to downgrade.

### Upgrades and downgrades

- **The database records the oldest version that can run it.** A new
  table, `tessera_compat`, created by migration 0035, holds the oldest
  Tessera version that can safely read and write the database. Each
  migration declares whether older versions can still run the database
  after it. Only one that they cannot raises the record, to the version
  that introduced it, in the same transaction as the change. Data-only
  steps such as 0034 never raise it. The value today is 2.0.0: migration
  0032 replaced the column 1.1.2 stores sign-ins in, and no later
  migration breaks an older version. A Tessera older than the record
  refuses to start and `tessera migrate` refuses to run (exit status 78).
  Nothing is written, and the message names both versions and the next
  step. A database a newer version used without raising the record runs,
  with a note in the log. Restoring a backup whose record names a newer
  version is refused with the version it needs.
- **What a version is, for this check.** Tessera compares the record with
  the release compiled into it, never with the version a build flag sets
  for display, so a Docker image built with no version or with a git hash
  runs its databases like the release it is. Versions are strictly
  `MAJOR.MINOR.PATCH`, with an optional pre-release suffix that sorts
  before its release as in Semantic Versioning (2.2.0-rc1 is newer than
  2.1.3 and older than 2.2.0). A record that holds anything else (empty,
  a word, `v2.1.3`, a number, more than one row) means the database was
  edited by hand or damaged. Tessera then refuses to start or migrate
  (status 78) and changes nothing, and a restore of such a backup is
  refused. A missing record (a database from before 2.1.3) is worked out
  from the migrations, as before.
- **A copy of the database before each upgrade.** Before applying
  migrations to an existing database, a start or `tessera migrate`
  copies it into `backups/` in the data directory (mode 0700, each copy
  0600) as `tessera-pre-<last migration>-<UTC time>.db`. It keeps the
  newest copy for each of the last three starting points, so at most
  three copies. The copy is written under a temporary name, synced, and
  then renamed, so a crash never leaves a partial copy under a backup's
  name. If the copy cannot be made, nothing is migrated and Tessera
  exits with status 1, so systemd retries; a full disk says how much
  space is needed and how much is free. When a migration fails and the
  start is retried, each attempt takes a fresh copy and removes the one
  the earlier attempt took, so the copy is always current and retries
  never push out copies from other starting points. The folder must be a
  real directory: a symbolic link or a file in its place is refused
  (status 78), and a folder other users can write is made private. The
  README's "Pre-upgrade backups" says how to put one back. The copy is
  the database as it was when the start began, so stop anything else
  that writes the database directly (a `sqlite3` session, say) before
  upgrading.
- **The package says when Tessera did not come back up.** After the
  deb, rpm or apk script restarts Tessera on a system running systemd,
  it waits a few seconds and checks that the service is running and not
  restarting over and over. If it is not, it prints the `journalctl`
  command to read why and points to the backups folder. The install
  itself never fails over it. On Alpine with OpenRC it prints the
  `rc-service tessera restart` and `rc-service tessera status` commands.

### Packages

- **An apk upgrade runs the package script.** The apk package had no
  upgrade script; it now runs the same one as a new install. On an apk
  system that runs systemd, that restarts Tessera after an upgrade, as the
  deb and rpm packages do. On Alpine with OpenRC the script only sets the
  ownership and permissions of Tessera's files, so restart Tessera yourself
  after upgrading.

## Upgrading

Before installing, check `storage.dsn` in the config file if it is a
`file:` URI. 2.1.3 refuses to start with the forms below, and 2.1.2 opened
most of them. Change each one so it names the file 2.1.2 actually opened;
otherwise 2.1.3 starts on a new, empty database while your data stays in
the old file.

- A `#`: remove it and everything after it. SQLite ignored them, so
  `file:t.db#x` opened `t.db`.
- A `%` in the path not followed by two hex digits: write that `%` as
  `%25`. SQLite read it as a literal `%`, so `file:x%zz.db` opened
  `x%zz.db`.
- `%00` in the path: end the path where the `%00` was. SQLite used the name
  up to it, so `file:t%00x.db` opened `t`.
- `mode=` or `vfs=` given twice: keep only the last one, which is the one
  SQLite used.

An empty `mode=` or `vfs=`, and a bad `%` in the query, already failed in
2.1.2; 2.1.3 refuses them with a message that says what to change. You can
also replace the URI with the plain path of the file 2.1.2 opened, such as
`/var/lib/tessera/tessera.db`. The packaged config uses a plain path and
needs no change.

If your 2.1.2 log shows `api server stopped with error`, 2.1.2 kept
collecting with no API, so the failure was easy to miss on a headless
install. If the error was about the certificate or key, 2.1.3 refuses to
start, so first fix `api.tls_cert_file` and `api.tls_key_file`: when both
are set, they must name readable files that make a matching pair.

Otherwise, install 2.1.3 over 2.1.2 the same way you installed 2.1.2.
The first start copies the database into `/var/lib/tessera/backups`,
then applies migrations 0034 and 0035; nothing else needs to be done.
The copy needs free space of about the database's size. An install
upgrading from 1.1.x or 2.0.x takes its schema migrations first, then
0034 and 0035. To run them by hand with the service stopped, use
`tessera migrate`, which prints the backup it took and what it repaired.

## Downgrading

From 2.1.3 on, the database records the oldest Tessera version that can
safely run it (see "Upgrades and downgrades" above). Today that is 2.0.0.
Older versions do not read the record and cannot be changed to, so they
keep the behavior below.

- 2.1.2 runs a database that 2.1.3 has used. Migrations 0034 and 0035
  change no table 2.1.2 uses, so it finds the tables it expects.
- 2.0.0 and later refuse to restore a backup made by 2.1.3, as one made by
  a newer version.
- Going back to 2.0.1 turns two-step sign-in off: 2.0.1 does not
  know it, so administrators who set up an authenticator app sign in with
  their password alone.
- 1.1.2 cannot run a 2.0 or later database: 2.0 changed how sign-ins are
  stored, and no one can sign in to 1.1.2 on it. The README said 1.1.2
  ran it with its exclusions lost; that was wrong. Put back a backup from
  before the upgrade instead.

To go back further than the database allows, stop Tessera, install the
older version, and put back a copy from before the upgrade, from
`/var/lib/tessera/backups` or a download, with the commands in the
README's "Recovering a damaged database".
