package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Upgrading from 0032 adds the two-step columns and table, keeps every
// account as it was with two-step sign-in off, and ends administrator
// sessions only: they passed the password alone, and two-step sign-in is now
// required for administrators.
func TestUpgradeFrom0032AddsTwoStep(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v0032.db")
	db := dbUpTo(t, path, 32)
	for _, q := range []string{
		`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'ada', 'x', 'admin', '2026-11-01T09:00:00.000Z', '2026-11-01T09:00:00.000Z'),
			(2, 'otto', 'x', 'operator', '2026-11-01T09:00:00.000Z', '2026-11-01T09:00:00.000Z')`,
		`INSERT INTO sessions (token_hash, user_id, username, role, expires_at) VALUES
			('h-admin', 1, 'ada', 'admin', '2099-01-01T00:00:00.000Z'),
			('h-operator', 2, 'otto', 'operator', '2099-01-01T00:00:00.000Z')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := st.Session(ctx, "h-admin"); ok {
		t.Error("an administrator session from before the upgrade survived it")
	}
	if _, _, ok, _ := st.Session(ctx, "h-operator"); !ok {
		t.Error("an operator session was ended by the upgrade")
	}
	for _, name := range []string{"ada", "otto"} {
		u, ok, err := st.UserByName(ctx, name)
		if err != nil || !ok {
			t.Fatalf("%s after the upgrade: %v %v", name, ok, err)
		}
		if u.TwoStep || u.TOTPSecret != "" || u.TOTPLastStep != 0 {
			t.Errorf("%s comes out of the upgrade with two-step state %+v", name, u)
		}
	}
	if n, err := st.RecoveryCodesLeft(ctx, 1); err != nil || n != 0 {
		t.Errorf("recovery codes after the upgrade: %d, %v", n, err)
	}
}

// The replay guard and recovery codes hold under the store's own checks:
// a step is claimed once, a recovery code is used once, and removing an
// account removes its codes.
func TestTwoStepStoreGuards(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "ts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (7, 'ada', 'x', 'admin', '2026-11-01T09:00:00.000Z', '2026-11-01T09:00:00.000Z')`); err != nil {
		t.Fatal(err)
	}
	if won, _ := st.ClaimTOTPStep(ctx, 7, 100); won {
		t.Error("a step was claimed for an account without two-step sign-in")
	}
	if err := st.EnableTOTP(ctx, 7, "sealed", 100, []string{"h1", "h2"}); err != nil {
		t.Fatal(err)
	}
	if won, _ := st.ClaimTOTPStep(ctx, 7, 100); won {
		t.Error("the confirming step was claimed again")
	}
	if won, _ := st.ClaimTOTPStep(ctx, 7, 101); !won {
		t.Error("the next step was refused")
	}
	if won, _ := st.ClaimTOTPStep(ctx, 7, 101); won {
		t.Error("the same step was claimed twice")
	}
	now := time.Now()
	if ok, _ := st.UseRecoveryCode(ctx, 7, "h1", now); !ok {
		t.Error("an unused recovery code was refused")
	}
	if ok, _ := st.UseRecoveryCode(ctx, 7, "h1", now); ok {
		t.Error("a recovery code worked twice")
	}
	if n, _ := st.RecoveryCodesLeft(ctx, 7); n != 1 {
		t.Errorf("%d codes left, want 1", n)
	}
	if err := st.DeleteUser(ctx, 7); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = st.db.QueryRow(`SELECT COUNT(1) FROM recovery_codes`).Scan(&left)
	if left != 0 {
		t.Errorf("%d recovery codes outlived their account", left)
	}
}
