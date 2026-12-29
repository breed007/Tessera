package app

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/breed007/Tessera/internal/secret"
)

// loadOrCreateMasterKey returns the settings-secret master key. When no key is
// supplied via env, one is generated and persisted in the data dir (0600) so
// secrets-at-rest works out of the box for .deb/Docker first runs without an env
// var to manage. The operator can still override with TESSERA_SECRET_KEY or
// back up the file. (§M11)
func loadOrCreateMasterKey(dataDir string) (string, error) {
	path := filepath.Join(dataDir, "secret.key")
	if b, err := os.ReadFile(path); err == nil {
		if k := strings.TrimSpace(string(b)); k != "" {
			return k, nil
		}
	}
	key := secret.GenerateKey()
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("app: write master key: %w", err)
	}
	return key, nil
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
		return "", fmt.Errorf("app: in-memory database: temporary directory: %w; %s", err, fix)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("app: in-memory database: temporary directory: %w; %s", err, fix)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("app: in-memory database: the temporary directory %s is not a directory; %s", resolved, fix)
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
