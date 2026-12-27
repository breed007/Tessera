# Tessera 2.1.0

Tessera 2.1 adds two-step sign-in. After the password, an account enters a
six-digit code from an authenticator app on a phone. **It is required for
administrators**, so every administrator sets it up at the next sign-in after
the upgrade. Have a phone with an authenticator app at hand before you
install it.

## What's new

- **Two-step sign-in with an authenticator app.** Tessera uses standard
  time-based codes (RFC 6238), so Microsoft Authenticator, Google
  Authenticator and other common apps all work. Setting it up takes one QR
  code and one code from the app. The QR code is drawn by Tessera itself;
  the key is never sent to another service.
- **Required for administrators, optional for everyone else.** An
  administrator without it sets it up as part of signing in, before anything
  else opens. Operators and viewers can turn it on, or off, under **Settings →
  Your account**. API tokens are not affected.
- **Recovery codes.** Ten single-use codes are shown once when you set it up.
  Each one signs you in once if you lose your phone, and the sign-in tells you
  how many are left. Make a new set under **Settings → Your account**, with a
  code from the app.
- **Changes ask for the second factor.** Once two-step sign-in is on, moving
  it to a new app or turning it off asks for a code from the app or a
  recovery code. Lost your phone? Sign in with a recovery code, then set up
  the new phone with another.
- **Role changes.** Promoting someone to administrator signs them out, and
  they set up two-step sign-in at their next sign-in. A demoted administrator
  keeps it on and may turn it off.
- **Resets.** **Settings → Users** shows who has two-step sign-in on, and an
  administrator can reset it for someone else. A sole administrator who has
  lost both the app and the recovery codes can reset it on the host with
  `tessera user reset-2fa`.
- **First-run setup** now goes from creating the administrator straight to
  setting up the authenticator app, and then to choosing networks.

## Fixes

- **Hidden devices: the known gap from 2.0.1 is closed.** A brand-new
  device at a hidden address, or inside a hidden range, no longer shows a
  viewer its hardware address and host name in the observations for up to
  one reconcile. The same goes the other way: a hidden hardware address no
  longer shows the address it has just been seen at. Only sightings that show
  a device holds an address count (ARP, DHCP, the controller, Proxmox, manual
  entries), not mDNS answers a sleep proxy gives for other hosts. A gateway
  that answers for a honeypot the controller declared is not hidden with the
  honeypot.
- **A visible device on a hidden device's old address stays visible.** Its
  hardware address and host name are shown as usual. The address itself is
  left out of the observations, devices and changes viewers see while it
  still belongs to the hidden device: for 10 minutes after the hidden device
  was last seen there, and, as in 2.0, for as long as it is the last address
  a hidden hardware address was seen at, which ends when that device turns up
  at another address. The message text of the visible device's own events,
  such as "New device: name (address)", can still include the address; see
  Known limits in SECURITY.md.
- **Faster viewer reads with many hidden devices.** With 2,000 hidden
  devices, a viewer's request for the events list went from 0.31 s to
  0.04 s in our tests.
- **User names that are taken.** Adding a user, or renaming one, to a name
  another account has now says "that user name is taken" instead of showing
  a database error. Names are compared without regard to case, as before.
- **Spaces and invisible characters in user names.** Spaces before and
  after a new user name, or a new name given in a rename, are removed, and a
  name that is only spaces is refused. So is a name with an invisible or
  control character, such as a zero-width space. Names are compared in one
  Unicode form (NFC), so "José" typed with a combining accent is the same
  name as "José" typed with the accented letter. Names saved with spaces by
  an earlier version are left as they are, so those accounts sign in exactly
  as before; a role change or password reset does not touch them, and
  renaming the account removes the spaces. A new name that matches one of
  those once trimmed counts as taken.
- **Signing in matches names the same way.** A user name typed in another
  case or Unicode form now signs in ("CAFÉ" finds "café"), as it is already
  counted as taken when adding a user. A name typed exactly as stored always
  finds that account. If two accounts made by an earlier version match a
  typed name only this way, the sign-in is refused with a message saying so;
  type the name exactly, or rename one of them.

## Upgrade notes

- **Administrators are signed out by the upgrade** (migration 0033) and set
  up two-step sign-in when they sign in again: password, then a QR code to
  scan, then the first code from the app, then the recovery codes to save.
  Operators and viewers stay signed in.
- **Save the recovery codes somewhere other than the phone.** They are shown
  only once. Without the app and without a recovery code, another
  administrator has to reset your two-step sign-in, or, for a sole
  administrator, someone with root on the host:

  ```sh
  sudo tessera user reset-2fa -config /etc/tessera/config.yaml -user <name>
  ```

  This works with the service running. The account is signed out everywhere
  and sets up a new app at the next sign-in.
- **The secret is encrypted with `secret.key`**, like stored controller
  credentials. Keep that file with your backups. A backup restored onto a
  server with another key still works, but each account with two-step sign-in
  signs in once with a recovery code and sets up its app again; Tessera never
  lets an account past the second step because its key cannot be read. An
  account with no recovery code left needs a reset. The service log at start
  says how many accounts are affected.
- **Phone clocks matter.** Codes are accepted 30 seconds either side of the
  server's clock. If codes are refused, check that the phone and the Tessera
  host both set their time automatically.
- **Behind a reverse proxy**, wrong codes count toward the same per-address
  sign-in lockout as wrong passwords, as well as a per-account one.
- **New API routes** for the second step and for Your account are listed in
  `/api/openapi.json` under "sign-in" and "account". `/api/v1/me` gains a
  `two_step` object and `/api/v1/users` a `two_step_state` field.
  `POST /api/v1/users` and `PUT /api/v1/users/{id}` answer 409 instead of
  400 for a user name that is taken.
- **New dependency:** `rsc.io/qr` (BSD 3-Clause) draws the QR code. It is
  listed in `NOTICE.md`.

## Downgrading

Tessera 2.0 knows nothing of two-step sign-in. Pointed at a 2.1 database, it
starts, but every account, administrators included, signs in with the
password alone. Restore the backup you took before the upgrade instead. If
you do go back to 2.1 afterward, the sessions 2.0 opened are refused for
administrators and for anyone with two-step sign-in on, so they sign in again
through the code step. A 2.1
backup cannot be restored into 2.0: its restore refuses a database from a
newer version.
