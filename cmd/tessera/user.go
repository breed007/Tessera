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
	owner, haveOwner := fileOwner(dsn)
	if !haveOwner {
		return fmt.Errorf("user reset-2fa: no database at %s; check storage.dsn in the config", dsn)
	}
	st, err := sqlite.Open(dsn)
	if err != nil {
		return err
	}
	u, err := account.NewManager(st).ResetTwoStepByName(context.Background(), "cli", *name)
	_ = st.Close()
	// Run as root, SQLite may have created its -wal and -shm files owned by
	// root, which the service could not then open. Give them back.
	restoreOwner(dsn, owner)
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

func restoreOwner(dsn string, o uidGid) {
	if o.uid < 0 {
		return
	}
	for _, p := range []string{dsn, dsn + "-wal", dsn + "-shm"} {
		_ = os.Lchown(p, o.uid, o.gid) // best effort; a no-op unless root
	}
}
