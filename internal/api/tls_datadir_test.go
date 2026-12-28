package api

import (
	"os"
	"testing"

	"github.com/breed007/Tessera/internal/config"
)

// Without a data directory the self-signed certificate is refused rather
// than written into the working directory.
func TestSelfSignedNeedsDataDir(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	srv := New(Options{ListenAddr: "127.0.0.1:0", EffectiveConfig: config.Default()})
	if _, _, err := srv.ensureTLS(); err == nil {
		t.Fatal("ensureTLS with no data directory succeeded")
	}
	if entries, _ := os.ReadDir(cwd); len(entries) > 0 {
		t.Errorf("ensureTLS left %v in the working directory", entries)
	}
}
