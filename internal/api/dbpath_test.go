package api

import "testing"

// Backups, restores and the database size work on the file a DSN names,
// including a file: URI (2.1.3), not on the DSN text.
func TestDBPathResolvesFileURIs(t *testing.T) {
	for dsn, want := range map[string]string{
		"/var/lib/tessera/tessera.db":                         "/var/lib/tessera/tessera.db",
		"/var/lib/tessera/tessera.db?_pragma=foreign_keys(1)": "/var/lib/tessera/tessera.db",
		"file:/var/lib/tessera/tessera.db?_pragma=x(1)":       "/var/lib/tessera/tessera.db",
		"file:///var/lib/tessera/tessera.db":                  "/var/lib/tessera/tessera.db",
		":memory:":                                            ":memory:",
	} {
		if got := dbPath(dsn); got != want {
			t.Errorf("dbPath(%q) = %q, want %q", dsn, got, want)
		}
	}
}
