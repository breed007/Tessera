package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/breed007/Tessera/internal/secret"
)

// keyFileName is the master key's file in the data directory, and
// keyTempPrefix starts the name of the temporary file a new key is written
// to before it is renamed into place.
const (
	keyFileName   = "secret.key"
	keyTempPrefix = ".secret.key-"
)

// loadOrCreateMasterKey returns the settings-secret master key. When no key is
// supplied via env, one is generated and persisted in the data dir (0600) so
// secrets-at-rest works out of the box for .deb/Docker first runs without an env
// var to manage. The operator can still override with TESSERA_SECRET_KEY or
// back up the file. (§M11)
//
// The caller must hold the data directory lock (lock, as proof). Under it no
// other Tessera can create the key at the same time, so the key is written
// to a temporary file and renamed into place, which works on every file
// system, including ones without hard links such as FAT32 and exFAT.
//
// An existing secret.key is never written over: replacing a key that could
// not be read would make every stored credential and authenticator key
// unreadable for good. How each kind of file that is not a usable key ends
// the start:
//
//   - missing (nothing at the name): a key is created;
//   - a regular file that cannot be read: exit 1, retried, since
//     permissions or a mount can be fixed;
//   - a symbolic link to nothing: exit 1, retried, since it may point into
//     a mount that is not up yet; a key is never created through it;
//   - empty, only spaces or not a key, a directory, a FIFO, a socket or a
//     device, or a symbolic link loop or one onto any of those: refused
//     (exit 78), since no retry turns them into a key.
func loadOrCreateMasterKey(dataDir string, lock *os.File) (string, error) {
	if lock == nil {
		return "", errors.New("app: internal error: secret.key is read without the data directory lock")
	}
	path := filepath.Join(dataDir, keyFileName)
	const recover = "restore secret.key from a backup, or set TESSERA_SECRET_KEY to the key; do not delete the file unless no stored secret needs it"
	removeKeyLeftovers(dataDir)

	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return createMasterKey(dataDir, path)
	case err != nil:
		return "", fmt.Errorf("app: cannot inspect the master key file %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(path)
		tfi, err := os.Stat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", fmt.Errorf("app: the master key file %s is a symbolic link to %s, which does not exist; mount or restore it, or set TESSERA_SECRET_KEY (no new key is created through a link)", path, target)
		case errors.Is(err, syscall.ELOOP):
			return "", Refused(fmt.Errorf("app: the master key file %s is a symbolic link loop; %s", path, recover))
		case err != nil:
			return "", fmt.Errorf("app: cannot follow the master key file %s to %s: %w", path, target, err)
		}
		fi = tfi
	}
	if !fi.Mode().IsRegular() {
		return "", Refused(fmt.Errorf("app: the master key file %s is not a regular file (%s); %s", path, fi.Mode().Type(), recover))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("app: cannot read the master key file %s: %w; make it readable by the user Tessera runs as (it is not replaced)", path, err)
	}
	k := strings.TrimSpace(string(b))
	if k == "" {
		return "", Refused(fmt.Errorf("app: master key file %s is empty; %s", path, recover))
	}
	if _, err := secret.New(k); err != nil {
		return "", Refused(fmt.Errorf("app: master key file %s does not hold a valid key (%v); %s", path, err, recover))
	}
	return k, nil
}

// createMasterKey writes a new key to path, which the caller has just found
// missing while holding the data directory lock. The key goes to a
// temporary file in the same directory, 0600, is synced, and is renamed into
// place; then the directory is synced so the name survives a crash. A crash
// part way leaves a temporary file, never an empty or partial secret.key.
func createMasterKey(dataDir, path string) (string, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return "", err
	}
	key := secret.GenerateKey()
	tmp, err := os.CreateTemp(dataDir, keyTempPrefix+"*")
	if err != nil {
		return "", fmt.Errorf("app: write master key: %w", err)
	}
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", fmt.Errorf("app: write master key: %w", err)
	}
	if _, err := tmp.WriteString(key + "\n"); err != nil {
		tmp.Close()
		return "", fmt.Errorf("app: write master key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", fmt.Errorf("app: write master key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("app: write master key: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", fmt.Errorf("app: write master key: %w", err)
	}
	done = true
	if d, err := os.Open(dataDir); err == nil {
		_ = d.Sync() // best effort: not every file system syncs a directory
		_ = d.Close()
	}
	return key, nil
}

// removeKeyLeftovers deletes temporary files a crash while creating the key
// left in the data directory. The caller holds the lock, so none of them is
// in use. Only regular files named exactly like createMasterKey's temporary
// files are removed, judged by Lstat, so a symbolic link is never followed.
func removeKeyLeftovers(dataDir string) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Name(), keyTempPrefix)
		if !ok || rest == "" || strings.Trim(rest, "0123456789") != "" {
			continue
		}
		p := filepath.Join(dataDir, e.Name())
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			_ = os.Remove(p)
		}
	}
}

// newSetupToken generates the one-time first-run setup token and persists it to a
// root/tessera-only file (also logged) so completing first-run setup requires
// host access — preventing a stranger on the LAN from claiming the admin account.
//
// check, when set, runs before the write (an in-memory instance's private
// directory; see scratchDir).
func newSetupToken(dataDir string, check func() error) (token, file string, err error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = hex.EncodeToString(b)
	file = filepath.Join(dataDir, "setup-token")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return "", "", err
	}
	if check != nil {
		if err := check(); err != nil {
			return "", "", err
		}
	}
	if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
		return "", "", err
	}
	return token, file, nil
}

// scratchDir is the private directory an in-memory instance uses in place
// of a data directory. It remembers the directory it created, so a write
// can first make sure the path still names that directory and not one put
// in its place.
type scratchDir struct {
	path string
	made os.FileInfo
}

// newScratchDir makes the private directory under the system temporary
// directory. os.MkdirTemp creates it 0700, so only the user Tessera runs as
// can read the setup token written there, and starting in a directory that
// user cannot write does not matter. A temporary directory where another
// user could rename the new directory and put their own in its place is
// refused: it must be absolute, and sticky or writable only by its owner,
// who is this user or root.
func newScratchDir() (*scratchDir, error) {
	parent, err := privateTempRoot(os.TempDir())
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, "tessera-memory-")
	if err != nil {
		return nil, fmt.Errorf("app: in-memory database: create a private directory: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		_ = os.Remove(dir)
		return nil, fmt.Errorf("app: in-memory database: create a private directory: %w", err)
	}
	return &scratchDir{path: dir, made: fi}, nil
}

// privateTempRoot resolves the temporary directory and checks that no other
// user can replace an entry in it. A relative path, an unsafe mode or a
// foreign owner is a config refusal (ErrConfig); a directory that is missing
// or cannot be read is not, since it may appear once a mount is ready.
func privateTempRoot(tmp string) (string, error) {
	const fix = "set TMPDIR to a private directory, such as one owned by the user Tessera runs as with mode 0700"
	if !filepath.IsAbs(tmp) {
		return "", Refused(fmt.Errorf("app: in-memory database: the temporary directory %q is not an absolute path; %s", tmp, fix))
	}
	resolved, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		// EvalSymlinks does not say why in a form errors.Is can test, so
		// ask stat: a symlink loop or a file where a directory should be is
		// the setting's fault and no retry fixes it; anything else (not
		// there yet, no permission) might clear up.
		_, serr := os.Stat(tmp)
		switch {
		case errors.Is(serr, syscall.ELOOP):
			return "", Refused(fmt.Errorf("app: in-memory database: the temporary directory %s is a symbolic link loop; %s", tmp, fix))
		case errors.Is(serr, syscall.ENOTDIR):
			return "", Refused(fmt.Errorf("app: in-memory database: the temporary directory %s passes through a file that is not a directory; %s", tmp, fix))
		}
		return "", fmt.Errorf("app: in-memory database: temporary directory %s: %w; %s", tmp, err, fix)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("app: in-memory database: temporary directory %s: %w; %s", resolved, err, fix)
	}
	if !fi.IsDir() {
		return "", Refused(fmt.Errorf("app: in-memory database: the temporary directory %s is not a directory; %s", resolved, fix))
	}
	// The same rule holds for every directory above it: another user who
	// can rename an entry anywhere on the path can swap the whole subtree.
	for dir := resolved; ; dir = filepath.Dir(dir) {
		if dir != resolved {
			if fi, err = os.Stat(dir); err != nil {
				return "", fmt.Errorf("app: in-memory database: temporary directory: %w; %s", err, fix)
			}
		}
		what := "the temporary directory " + resolved
		if dir != resolved {
			what = "the directory " + dir + " above the temporary directory"
		}
		if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return "", Refused(fmt.Errorf("app: in-memory database: other users can write %s and it does not have the sticky bit, so they could replace Tessera's private directory; %s", what, fix))
		}
		if uid, ok := ownerOf(fi); ok && uid != 0 && uid != os.Geteuid() {
			return "", Refused(fmt.Errorf("app: in-memory database: %s belongs to another user; %s", what, fix))
		}
		if parent := filepath.Dir(dir); parent == dir {
			return resolved, nil
		}
	}
}

// ownerOf is the user that owns a file, where the platform reports one.
func ownerOf(fi os.FileInfo) (int, bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), true
	}
	return 0, false
}

// check reports whether the path still names the directory newScratchDir
// made: the same directory, not a symlink, owned by this user and private.
// Every write into it, and the removal at shutdown, checks first.
func (d *scratchDir) check() error {
	fi, err := os.Lstat(d.path)
	if err != nil {
		return fmt.Errorf("app: in-memory database: private directory %s: %w", d.path, err)
	}
	uid, _ := ownerOf(fi)
	if !fi.IsDir() || !os.SameFile(fi, d.made) || uid != os.Geteuid() || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("app: in-memory database: the private directory %s was replaced or changed; refusing to use it", d.path)
	}
	return nil
}

// remove deletes the directory, only if it is still the one that was made.
func (d *scratchDir) remove() error {
	if err := d.check(); err != nil {
		return err
	}
	return os.RemoveAll(d.path)
}
