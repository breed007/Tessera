//go:build unix

package sqlite

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A database SQLite cannot open is reported with its path, and classified
// as such for callers that give advice (migrate, run and reset-2fa).
func TestOpenNamesAnUnopenableDatabase(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open a file whatever its mode")
	}
	path := filepath.Join(t.TempDir(), "tessera.db")
	if err := os.WriteFile(path, nil, 0); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path + "?_pragma=busy_timeout(5000)")
	if err == nil {
		st.Close()
		t.Fatal("opened a database with mode 0")
	}
	if !CannotOpen(err) || ReadOnly(err) || !strings.Contains(err.Error(), path+":") || strings.Contains(err.Error(), "?_pragma") {
		t.Errorf("err = %v; want SQLITE_CANTOPEN naming %s", err, path)
	}
}
