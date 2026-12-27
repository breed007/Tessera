package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/breed007/Tessera/internal/account"
)

// sessionRows reads the stored session keys straight from the database file,
// the way anyone holding a copy of it would.
func sessionRows(t *testing.T, path string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT token_hash FROM sessions`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		out = append(out, h)
	}
	return out
}

// The database keeps only the SHA-256 of a session token. The stored value
// does not work as a cookie; the token does, until logout or expiry.
func TestSessionTokenIsHashedAtRest(t *testing.T) {
	ts, st, accounts, path := u7ServerAt(t)
	ctx := context.Background()
	if err := accounts.CreateUser(ctx, "seed", "ada", "synthetic-pass-1", account.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	tok := u7Login(t, accounts, "ada")
	stored := sessionRows(t, path)
	sum := sha256.Sum256([]byte(tok))
	if len(stored) != 1 || stored[0] != hex.EncodeToString(sum[:]) {
		t.Fatalf("stored sessions = %v, want only the hash of the token", stored)
	}
	if code, _ := u7Do(t, ts, "", stored[0], "GET", "/api/settings", nil); code != 401 {
		t.Errorf("stored hash used as a cookie → %d, want 401", code)
	}
	if code, _ := u7Do(t, ts, "", tok, "GET", "/api/settings", nil); code != 200 {
		t.Fatalf("session token → %d, want 200", code)
	}

	// Logout ends the session.
	if code, _ := u7Do(t, ts, "", tok, "POST", "/api/logout", nil); code != 200 && code != 204 {
		t.Fatalf("logout → %d", code)
	}
	if code, _ := u7Do(t, ts, "", tok, "GET", "/api/me", nil); code != 401 {
		t.Errorf("session after logout → %d, want 401", code)
	}

	// An expired session is refused and removed.
	tok = u7Login(t, accounts, "ada")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE sessions SET expires_at = '2000-01-01T00:00:00.000Z'`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if code, _ := u7Do(t, ts, "", tok, "GET", "/api/me", nil); code != 401 {
		t.Errorf("expired session → %d, want 401", code)
	}
	if n := len(sessionRows(t, path)); n != 0 {
		t.Errorf("expired session left %d rows", n)
	}

	// A role change ends the account's sessions.
	if err := accounts.CreateUser(ctx, "seed", "otto", "synthetic-pass-1", account.RoleOperator); err != nil {
		t.Fatal(err)
	}
	otto := u7Login(t, accounts, "otto")
	u, _, _ := st.UserByName(ctx, "otto")
	if code, body := u7Do(t, ts, testToken, "", "PUT", "/api/users/"+itoa(u.ID), map[string]any{"username": "otto", "role": "viewer"}); code != 200 {
		t.Fatalf("role change → %d %s", code, body)
	}
	if code, _ := u7Do(t, ts, "", otto, "GET", "/api/me", nil); code != 401 {
		t.Errorf("session after a role change → %d, want 401", code)
	}
}

// A backup holds no session at all, neither the token nor its hash, and
// taking one does not sign the admin out of the running server.
func TestBackupCarriesNoSession(t *testing.T) {
	ts, _, accounts, path := u7ServerAt(t)
	ctx := context.Background()
	if err := accounts.CreateUser(ctx, "seed", "ada", "synthetic-pass-1", account.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	tok := u7Login(t, accounts, "ada")
	hash := sessionRows(t, path)[0]

	req, _ := http.NewRequest("GET", ts.URL+"/api/backup", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("backup → %d", resp.StatusCode)
	}
	if bytes.Contains(body, []byte(tok)) || bytes.Contains(body, []byte(hash)) {
		t.Error("backup file contains the session token or its hash")
	}
	copyPath := filepath.Join(t.TempDir(), "backup.db")
	if err := os.WriteFile(copyPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := len(sessionRows(t, copyPath)); n != 0 {
		t.Errorf("backup holds %d sessions, want 0", n)
	}
	if code, _ := u7Do(t, ts, "", tok, "GET", "/api/me", nil); code != 200 {
		t.Errorf("live session after a backup → %d, want 200", code)
	}
}

// Wes's repro through the API: a real backup with a trigger that re-plants
// an admin session is refused at upload, and nothing is staged.
func TestRestoreRefusesABackupWithATrigger(t *testing.T) {
	ts, _, _, path := u7ServerAt(t)
	req, _ := http.NewRequest("GET", ts.URL+"/api/backup", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	file := filepath.Join(t.TempDir(), "hostile.db")
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("synthetic-evil-token"))
	for _, q := range []string{
		`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (1, 'bob', 'x', 'viewer', '2026-11-01T08:00:00.000Z', '2026-11-01T08:00:00.000Z')`,
		`CREATE TRIGGER t AFTER DELETE ON sessions BEGIN INSERT OR IGNORE INTO sessions VALUES ('` + hex.EncodeToString(sum[:]) + `', 1, 'bob', 'admin', '2099-01-01T00:00:00.000Z', 1); END`,
		`INSERT INTO sessions VALUES ('synthetic-hash', 1, 'bob', 'viewer', '2099-01-01T00:00:00.000Z', 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	hostile, _ := os.ReadFile(file)

	up, _ := http.NewRequest("POST", ts.URL+"/api/restore", bytes.NewReader(hostile))
	up.Header.Set("Authorization", "Bearer "+testToken)
	r, err := http.DefaultClient.Do(up)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 400 || !bytes.Contains(msg, []byte("Tessera does not create")) {
		t.Errorf("hostile restore → %d %s, want 400 naming the foreign schema", r.StatusCode, msg)
	}
	if _, err := os.Stat(path + ".restore"); !os.IsNotExist(err) {
		t.Error("a hostile backup was staged")
	}
}
