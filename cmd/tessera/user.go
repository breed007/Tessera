package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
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
	dsn := cfg.Storage.DSN
	dbPath, ok := sqlite.FilePath(dsn)
	if !ok {
		return fmt.Errorf("user reset-2fa: storage.dsn must name a database file, not %q", dsn)
	}
	owner, haveOwner := fileOwner(dbPath)
	if !haveOwner {
		return fmt.Errorf("user reset-2fa: no database at %s; check storage.dsn in the config", dbPath)
	}
	u, err := func() (account.User, error) {
		// Run as root, SQLite may create the -wal, -shm or -journal file
		// owned by root, which the service could not then open; with the
		// service stopped none of them exists beforehand. Every way out,
		// an error included, hands the files back after the database is
		// closed (the deferred calls run in reverse order).
		defer restoreOwner(dbPath, owner)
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

func fileOwner(path string) (uidGid, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return uidGid{}, false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uidGid{int(st.Uid), int(st.Gid)}, true
	}
	return uidGid{-1, -1}, true
}

// lchown is os.Lchown; a test records the calls instead.
var lchown = os.Lchown

// dbSidecars are the files SQLite keeps beside a database.
var dbSidecars = []string{"", "-wal", "-shm", "-journal"}

// restoreOwner gives the database and its SQLite files back to o, the
// database's owner before the command ran. Lchown, not Chown: a sidecar
// that is a symbolic link is not followed, so root never hands the link's
// target to the database's owner. A file that is not there is skipped.
// Best effort; as anyone but root it changes nothing.
func restoreOwner(dbPath string, o uidGid) {
	if o.uid < 0 {
		return
	}
	for _, suffix := range dbSidecars {
		_ = lchown(dbPath+suffix, o.uid, o.gid)
	}
}
