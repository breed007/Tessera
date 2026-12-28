package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// cmdUser holds account tasks run on the host. Today that is one: the way
// back in for an administrator who has lost their authenticator app and
// their recovery codes, when no other administrator can reset them.
//
//	tessera user reset-2fa -config /etc/tessera/config.yaml -user ada
func cmdUser(args []string) error {
	if len(args) == 0 || isFlag(args[0]) {
		return errors.New("user: name a task: reset-2fa")
	}
	switch args[0] {
	case "reset-2fa":
		return cmdResetTwoStep(args[1:])
	default:
		return fmt.Errorf("user: unknown task %q (reset-2fa)", args[0])
	}
}

// cmdResetTwoStep clears one account's two-step sign-in and signs it out
// everywhere. Reading the database takes host access (root, or the tessera
// user), which is what makes this safe to offer. It works with the service
// running; the account sets up a new app at its next sign-in (an
// administrator must; anyone else may).
func cmdResetTwoStep(args []string) error {
	fs := flag.NewFlagSet("user reset-2fa", flag.ContinueOnError)
	path := fs.String("config", "", "path to config file (required; packaged installs use "+packagedConfigPath+")")
	name := fs.String("user", "", "the account to reset (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("user reset-2fa: -user is required: name the account to reset")
	}
	cfg, _, err := loadConfig([]string{"-config", *path}, "user reset-2fa", true)
	if err != nil {
		return err
	}
	if cfg.Storage.Driver != "sqlite" {
		return fmt.Errorf("user reset-2fa: unsupported storage driver %q", cfg.Storage.Driver)
	}
	dsn, dbPath, err := absoluteDSN(cfg.Storage.DSN)
	if err != nil {
		return fmt.Errorf("user reset-2fa: %w", err)
	}
	if _, err := os.Lstat(dbPath); err != nil {
		return fmt.Errorf("user reset-2fa: no database at %s; check storage.dsn in the config", dbPath)
	}
	// Run as root, the command becomes the database's owner before it opens
	// anything, and refuses what it cannot do safely as root. The data
	// directory is the service account's to write in: as root, SQLite (and
	// the store's permission tightening) would follow a symbolic link
	// planted there as the database or a sidecar, onto any file.
	if geteuid() == 0 {
		if err := becomeOwner(dbPath); err != nil {
			return fmt.Errorf("user reset-2fa: %w", err)
		}
	}
	u, err := func() (account.User, error) {
		st, err := sqlite.Open(dsn)
		if err != nil {
			return account.User{}, err
		}
		defer st.Close()
		return account.NewManager(st).ResetTwoStepByName(context.Background(), "cli", *name)
	}()
	if errors.Is(err, account.ErrUserNotFound) {
		return fmt.Errorf("user reset-2fa: there is no account called %q", *name)
	}
	if sqlite.ReadOnly(err) {
		return fmt.Errorf("user reset-2fa: the database at %s can be read but not written: check that the account running the command (the service user, tessera on a packaged install) can write the file, the files beside it and its directory (%w)", dbPath, err)
	}
	if sqlite.CannotOpen(err) {
		return fmt.Errorf("user reset-2fa: cannot open the database at %s: check storage.dsn, that the account running the command (the service user, tessera on a packaged install) can read and write it, and that the data directory exists (%w)", dbPath, err)
	}
	if err != nil {
		return fmt.Errorf("user reset-2fa: %w (was the database upgraded to 2.1? run `tessera migrate` first)", err)
	}
	next := "can sign in with the password alone until they turn it on again"
	if u.Role == account.RoleAdmin {
		next = "sets up an authenticator app at the next sign-in"
	}
	fmt.Printf("Reset two-step sign-in for %s (%s). They are signed out everywhere and %s.\n", u.Username, u.Role, next)
	return nil
}

type uidGid struct{ uid, gid int }

// fileFacts is what Lstat says about a path, without following a link.
type fileFacts struct {
	uid, gid int // -1 when the platform does not say
	nlink    int // hard links; 0 when the platform does not say
	mode     fs.FileMode
}

func lstatFacts(path string) (fileFacts, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return fileFacts{}, err
	}
	f := fileFacts{uid: -1, gid: -1, mode: fi.Mode()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		f.uid, f.gid, f.nlink = int(st.Uid), int(st.Gid), int(st.Nlink)
	}
	return f, nil
}

// geteuid and dropTo are the system calls reset-2fa makes about who it
// runs as; a test records them instead.
var (
	geteuid = os.Geteuid
	dropTo  = dropPrivileges
)

// errDropUnsupported is dropPrivileges where the platform does not offer it.
var errDropUnsupported = errors.New("switching user is not supported on this platform")

// asOwner is the advice for every refusal: running as the owner needs none
// of this.
const asOwner = "run the command as the database's owner instead (for example sudo -u tessera tessera user reset-2fa ...)"

// rootPlan decides, for a command run as root, how the database may be
// opened: as its owner (switch true), as root (a root-owned database in a
// directory only root can write), or not at all. Both facts come from Lstat,
// so neither the directory nor the database may be a symbolic link: root
// would otherwise act on whatever the link names. Nor may the database have
// a second hard link: whoever can write the data directory could link in a
// file owned by another account, and root would become that account.
func rootPlan(dbPath string, dir, db fileFacts) (owner uidGid, switchTo bool, err error) {
	switch {
	case dir.mode&fs.ModeSymlink != 0 || !dir.mode.IsDir():
		return owner, false, fmt.Errorf("the database directory %s is a symbolic link or not a directory; as root that is not followed; %s", filepath.Dir(dbPath), asOwner)
	case db.mode&fs.ModeSymlink != 0:
		return owner, false, fmt.Errorf("%s is a symbolic link; as root that is not followed; point storage.dsn at the file itself, or %s", dbPath, asOwner)
	case !db.mode.IsRegular():
		return owner, false, fmt.Errorf("%s is not a regular file", dbPath)
	case db.nlink > 1:
		return owner, false, fmt.Errorf("%s has %d hard links; as root the owner of a linked file is not trusted; remove the other links, or %s", dbPath, db.nlink, asOwner)
	case db.uid < 0 || dir.uid < 0:
		return owner, false, fmt.Errorf("cannot tell who owns %s; %s", dbPath, asOwner)
	case db.uid > 0:
		return uidGid{db.uid, db.gid}, true, nil
	}
	// A root-owned database is opened as root only where no other account
	// can plant anything beside it.
	perm := dir.mode.Perm()
	if dir.uid != 0 || perm&0o002 != 0 || perm&0o020 != 0 && dir.gid != 0 {
		return owner, false, fmt.Errorf("%s is owned by root in a directory another account can write to; give the database to the service account, or %s", dbPath, asOwner)
	}
	return owner, false, nil
}

// becomeOwner applies rootPlan: it switches to the database's owner, or
// returns why it may not open the database as root.
func becomeOwner(dbPath string) error {
	dir, err := lstatFacts(filepath.Dir(dbPath))
	if err != nil {
		return err
	}
	db, err := lstatFacts(dbPath)
	if err != nil {
		return err
	}
	owner, switchTo, err := rootPlan(dbPath, dir, db)
	if err != nil || !switchTo {
		return err
	}
	if err := dropTo(owner.uid, owner.gid); errors.Is(err, errDropUnsupported) {
		return fmt.Errorf("this platform cannot switch to the database owner (uid %d); %s", owner.uid, asOwner)
	} else if err != nil {
		return fmt.Errorf("could not switch to the database owner (uid %d): %w", owner.uid, err)
	}
	return nil
}

// absoluteDSN returns dsn with its database path made absolute, and that
// path. The path is resolved before reset-2fa switches user, since the
// owner may not be able to read the directory the command was started in.
// A plain path keeps its query; a file: URI is written as file:<path>.
func absoluteDSN(dsn string) (string, string, error) {
	p, ok := dbFileOf(dsn)
	if !ok {
		return "", "", fmt.Errorf("storage.dsn must name a database file, not %q", dsn)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", "", err
	}
	if strings.ContainsAny(abs, "?#") {
		return "", "", fmt.Errorf("the database path %s contains ? or #, which a DSN cannot carry", abs)
	}
	if rest, isURI := strings.CutPrefix(dsn, "file:"); isURI {
		out := "file:" + strings.ReplaceAll(abs, "%", "%25")
		if _, q, ok := strings.Cut(rest, "?"); ok {
			out += "?" + q
		}
		return out, abs, nil
	}
	return abs + dsn[len(p):], abs, nil
}

// dbFileOf returns the database file a DSN names: a plain path, with or
// without a query, or a file: URI ("file:/var/lib/tessera/tessera.db?...",
// "file:///...", "file://localhost/..."). An in-memory database names none.
func dbFileOf(dsn string) (string, bool) {
	if p, ok := sqlite.FilePath(dsn); ok {
		return p, true
	}
	rest, ok := strings.CutPrefix(dsn, "file:")
	if !ok {
		return "", false
	}
	rest, query, _ := strings.Cut(rest, "?")
	if strings.Contains(query, "mode=memory") {
		return "", false
	}
	if a, ok := strings.CutPrefix(rest, "//"); ok {
		host, path, _ := strings.Cut(a, "/")
		if host != "" && host != "localhost" {
			return "", false
		}
		rest = "/" + path
	}
	if p, err := url.PathUnescape(rest); err == nil {
		rest = p
	}
	if rest == "" || rest == ":memory:" {
		return "", false
	}
	return rest, true
}
