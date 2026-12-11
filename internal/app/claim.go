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

// ExitInUse is the exit status for ErrInUse (EX_CONFIG from sysexits.h).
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
		return nil, fmt.Errorf("app: lock data directory: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, inUse{fmt.Sprintf("another Tessera is already using %s; stop it first", dir)}
		}
		return nil, fmt.Errorf("app: lock data directory: %w", err)
	}
	return f, nil
}

// claimStart takes the data directory lock and binds the listen address
// the database will ask for, before New changes anything.
func claimStart(fileCfg config.Config) (*claim, error) {
	lock, err := lockDataDir(filepath.Dir(fileCfg.Storage.DSN))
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
			return nil, inUse{fmt.Sprintf("%s is already in use, perhaps by another Tessera; stop it or change api.listen_addr", c.addr)}
		}
		return nil, fmt.Errorf("api: listen %s: %w", c.addr, err)
	}
	c.ln = ln
	return c, nil
}

// savedListenAddr is the listen address the effective configuration will
// have: the one saved in Settings when there is one (it overrides the file),
// else the file's. It reads the database without changing it; the data
// directory lock means nothing else is writing it.
func savedListenAddr(fileCfg config.Config) string {
	if fileCfg.Storage.Driver != "sqlite" {
		return fileCfg.API.ListenAddr
	}
	raw, ok := sqlite.PeekSetting(fileCfg.Storage.DSN, "config")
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
