package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// The host-side reset clears an administrator's two-step sign-in and ends
// their sessions, so a sole administrator who lost the app can get back in.
func TestUserResetTwoStep(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	ctx := context.Background()
	st, err := sqlite.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	m := account.NewManager(st)
	if err := m.CreateUser(ctx, "seed", "ada", "synthetic-pass-1", account.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	u, _, _ := st.UserByName(ctx, "ada")
	if err := st.EnableTOTP(ctx, u.ID, "sealed-value", 1, []string{"h"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "session-hash", u.ID, "ada", account.RoleAdmin, u.CreatedAt.AddDate(1, 0, 0), true); err != nil {
		t.Fatal(err)
	}
	st.Close()

	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("storage:\n  driver: sqlite\n  dsn: "+dsn+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"user", "reset-2fa", "-config", cfg}); err == nil || !strings.Contains(err.Error(), "-user is required") {
		t.Errorf("without -user → %v", err)
	}
	if err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "nobody"}); err == nil || !strings.Contains(err.Error(), "no account") {
		t.Errorf("unknown account → %v", err)
	}
	if err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "ADA"}); err != nil {
		t.Fatalf("reset → %v", err)
	}

	st, _ = sqlite.Open(dsn)
	defer st.Close()
	u, _, _ = st.UserByName(ctx, "ada")
	if u.TwoStep {
		t.Error("two-step sign-in still on after the reset")
	}
	if _, _, ok, _ := st.Session(ctx, "session-hash"); ok {
		t.Error("a session survived the reset")
	}
	if n, _ := st.RecoveryCodesLeft(ctx, u.ID); n != 0 {
		t.Errorf("%d recovery codes survived the reset", n)
	}
	if err := run([]string{"user"}); err == nil {
		t.Error("user with no task succeeded")
	}
}
