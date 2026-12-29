package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// ErrInUse means another process holds what this one needs: the data
// directory (another Tessera on the same database) or the listen port. The
// daemon exits with ExitInUse for it, which the systemd unit does not
// restart, since retrying every few seconds cannot free either one.
var ErrInUse = errors.New("in use")

// inUse is an ErrInUse that says what is held, and by whom.
type inUse struct{ msg string }

func (e inUse) Error() string        { return e.msg }
func (e inUse) Is(target error) bool { return target == ErrInUse }

// ErrNoLock means the data directory cannot be locked at all: a file
// system without flock (some network mounts), or no permission to create
// the lock file. Tessera will not run unlocked, since two instances on one
// database corrupt each other's view of it. It exits with ExitInUse too.
var ErrNoLock = errors.New("cannot lock the data directory")

// noLock is an ErrNoLock with the reason.
type noLock struct {
	dir string
	err error
}

func (e noLock) Error() string {
	return fmt.Sprintf("cannot lock the data directory %s (%v); keep it on a local file system that supports locking, writable by the user Tessera runs as", e.dir, e.err)
}
func (e noLock) Is(target error) bool { return target == ErrNoLock }

// ErrConfig means the content of the configuration, or of the environment
// Tessera was started in, is refused: a relative or unsafe TMPDIR, a
// storage.dsn SQLite would read differently, an unsupported driver, a
// malformed TESSERA_SECRET_KEY, a config file that does not parse, or a
// database a migration cannot apply to (a SQL or schema error). No
// retry can fix any of them, so it exits with ExitInUse too. A file that is
// missing or unreadable is not ErrConfig: it may appear once a mount is
// ready, so it exits 1 and the service manager retries.
var ErrConfig = errors.New("configuration refused")

// configErr is an ErrConfig wrapping the refusal, whose message it keeps.
type configErr struct{ err error }

func (e configErr) Error() string        { return e.err.Error() }
func (e configErr) Unwrap() error        { return e.err }
func (e configErr) Is(target error) bool { return target == ErrConfig }

// Refused marks err as a configuration refusal (ErrConfig); nil stays nil.
func Refused(err error) error {
	if err == nil {
		return nil
	}
	return configErr{err}
}

// ExitInUse is the exit status for ErrInUse, ErrNoLock and ErrConfig
// (EX_CONFIG from sysexits.h).
const ExitInUse = 78

// lockFileName is the lock taken on the data directory.
const lockFileName = "tessera.lock"

// claim is what a starting daemon holds before it changes anything: the
// lock on its data directory and, when it can tell the address, its
// listening socket. Taking both first means a second instance, or one whose
// port is taken, exits before it swaps in a restore, migrates the database or
// writes a new setup token.
type claim struct {
	lock *os.File
	ln   net.Listener
	addr string // the address ln was bound with
}

// lockDataDir takes an exclusive lock on dir's lock file. The kernel drops
// it when the process exits, however it exits, so a crash leaves no stale
// lock behind. The lock file itself is empty and never removed.
func lockDataDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, lockFileName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, noLock{dir: dir, err: err}
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, inUse{fmt.Sprintf("another Tessera is already using %s; stop it first", dir)}
		}
		return nil, noLock{dir: dir, err: err}
	}
	return f, nil
}

// dataDirOf is the directory holding the database a DSN names, whether the
// DSN is a plain path or a file: URI (sqlite.DatabaseFile). An in-memory
// database has none and reports false: nothing on disk is shared, so there
// is nothing to lock.
func dataDirOf(dsn string) (string, bool) {
	p, ok := sqlite.DatabaseFile(dsn)
	if !ok {
		return "", false
	}
	return filepath.Dir(p), true
}

// logDatabase is how the log names the database: the file, without the
// query a DSN may carry (it could hold something private), or "in memory".
func logDatabase(dsn string) string {
	if p, ok := sqlite.DatabaseFile(dsn); ok {
		return p
	}
	return "in memory"
}

// lockStore takes the data directory lock for the configured database, or
// returns nil without one for an in-memory database. A file: URI that
// SQLite would read differently is refused first, so the lock is never taken
// on one directory while SQLite opens a file in another.
func lockStore(cfg config.Config) (*os.File, error) {
	if err := sqlite.CheckDSN(cfg.Storage.DSN); err != nil {
		return nil, Refused(err)
	}
	dir, ok := dataDirOf(cfg.Storage.DSN)
	if !ok {
		return nil, nil
	}
	return lockDataDir(dir)
}

// claimStart takes the data directory lock and binds the listen address
// the database will ask for, before New changes anything.
func claimStart(fileCfg config.Config) (*claim, error) {
	lock, err := lockStore(fileCfg)
	if err != nil {
		return nil, err
	}
	c := &claim{lock: lock}
	if !fileCfg.API.Enabled {
		return c, nil
	}
	c.addr = savedListenAddr(fileCfg)
	ln, err := net.Listen("tcp", c.addr)
	if err != nil {
		c.release()
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, portInUse(c.addr, c.addr != fileCfg.API.ListenAddr)
		}
		return nil, fmt.Errorf("api: listen %s: %w", c.addr, err)
	}
	c.ln = ln
	return c, nil
}

// portInUse says a listen address is taken, and where that address comes
// from: after a restore it is the backup's saved setting, not the file the
// operator would look in first.
func portInUse(addr string, fromSettings bool) error {
	where := "change api.listen_addr in the config file"
	if fromSettings {
		where = "free the port: this address comes from Settings in the database, not the config file (a restored backup brings its own, and the database it replaced is kept beside it as .prev)"
	}
	return inUse{fmt.Sprintf("%s is already in use, perhaps by another Tessera; stop it, or %s", addr, where)}
}

// savedListenAddr is the listen address the effective configuration will
// have: the one saved in Settings when there is one (it overrides the file),
// else the file's. It reads the database without changing it; the data
// directory lock means nothing else is writing it.
func savedListenAddr(fileCfg config.Config) string {
	if fileCfg.Storage.Driver != "sqlite" {
		return fileCfg.API.ListenAddr
	}
	path, ok := sqlite.DatabaseFile(fileCfg.Storage.DSN)
	if !ok {
		return fileCfg.API.ListenAddr
	}
	raw, ok := sqlite.PeekSetting(path, "config")
	if !ok {
		return fileCfg.API.ListenAddr
	}
	var e struct {
		Addr string `json:"api_listen_addr"`
	}
	if json.Unmarshal([]byte(raw), &e) != nil || e.Addr == "" {
		return fileCfg.API.ListenAddr
	}
	return e.Addr
}

// takeListener hands over the bound socket when it is for addr. When it is
// not (a restored database brought another address), it is closed and the
// server binds addr itself when it starts.
func (c *claim) takeListener(addr string) net.Listener {
	if c == nil {
		return nil
	}
	ln := c.ln
	c.ln = nil
	if ln != nil && addr != c.addr {
		_ = ln.Close()
		return nil
	}
	return ln
}

// release lets go of everything still held.
// lockFile is the held data directory lock, or nil (nil-safe).
func (c *claim) lockFile() *os.File {
	if c == nil {
		return nil
	}
	return c.lock
}

func (c *claim) release() {
	if c == nil {
		return
	}
	if c.ln != nil {
		_ = c.ln.Close()
		c.ln = nil
	}
	if c.lock != nil {
		_ = c.lock.Close()
		c.lock = nil
	}
}
