package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/breed007/Tessera/internal/account"
)

// This file implements account.Store (§M10): users, sessions, and audit.

func (s *Store) CreateUser(ctx context.Context, u account.User) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)`,
		u.Username, u.PasswordHash, string(u.Role), ft(u.CreatedAt), ft(u.UpdatedAt))
	if err != nil {
		return 0, fmt.Errorf("sqlite: create user: %w", err)
	}
	return res.LastInsertId()
}

func scanUser(row interface{ Scan(...any) error }) (account.User, error) {
	var u account.User
	var role, created, updated string
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &created, &updated); err != nil {
		return account.User{}, err
	}
	u.Role = account.Role(role)
	u.CreatedAt, _ = parseTime(created)
	u.UpdatedAt, _ = parseTime(updated)
	return u, nil
}

const userCols = `id, username, password_hash, role, created_at, updated_at`

func (s *Store) UserByName(ctx context.Context, name string) (account.User, bool, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username = ? COLLATE NOCASE`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return account.User{}, false, nil
	}
	if err != nil {
		return account.User{}, false, err
	}
	return u, true, nil
}

func (s *Store) UserByID(ctx context.Context, id int64) (account.User, bool, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return account.User{}, false, nil
	}
	if err != nil {
		return account.User{}, false, err
	}
	return u, true, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]account.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []account.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUser(ctx context.Context, u account.User) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE users SET username = ?, password_hash = ?, role = ?, updated_at = ? WHERE id = ?`,
		u.Username, u.PasswordHash, string(u.Role), ft(u.UpdatedAt), u.ID)
	return err
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	return err
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM users WHERE role = 'admin'`).Scan(&n)
	return n, err
}

// ── sessions ─────────────────────────────────────────────────────────────────
//
// The store only ever sees the SHA-256 of a session token (account.Manager
// hashes it), so the table holds nothing a copy of the database could sign in
// with.

func (s *Store) CreateSession(ctx context.Context, tokenHash string, userID int64, username string, role account.Role, expires time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, username, role, expires_at) VALUES (?, ?, ?, ?, ?)`,
		tokenHash, userID, username, string(role), ft(expires))
	return err
}

// Session returns the account id a live session belongs to.
func (s *Store) Session(ctx context.Context, tokenHash string) (int64, bool, error) {
	var userID int64
	var expires string
	err := s.db.QueryRowContext(ctx, `SELECT user_id, expires_at FROM sessions WHERE token_hash = ?`, tokenHash).
		Scan(&userID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	exp, _ := parseTime(expires)
	if time.Now().After(exp) {
		_ = s.DeleteSession(ctx, tokenHash)
		return 0, false, nil
	}
	return userID, true, nil
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// DeleteSessionsForUser signs an account out everywhere except, when keep is
// not empty, the session with that token hash: used when the account's role or
// password changes or it is removed, so the change takes effect at once.
func (s *Store) DeleteSessionsForUser(ctx context.Context, userID int64, keep string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`, userID, keep)
	return err
}

func (s *Store) PruneSessions(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, ft(now))
	return err
}

func (s *Store) Audit(ctx context.Context, username, action, detail string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit (at, username, action, detail) VALUES (?, ?, ?, ?)`,
		ft(time.Now()), username, action, detail)
	return err
}

func (s *Store) CreateAPIToken(ctx context.Context, t account.APIToken) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO api_tokens (name, token_hash, role, created_at, created_by, last_used_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, t.Name, t.Hash, string(t.Role), ft(t.CreatedAt), t.CreatedBy, "", optTime(t.ExpiresAt))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListAPITokens(ctx context.Context) ([]account.APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, role, created_at, created_by, last_used_at, expires_at FROM api_tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []account.APIToken
	for rows.Next() {
		var t account.APIToken
		var role, at, lu, exp string
		if err := rows.Scan(&t.ID, &t.Name, &role, &at, &t.CreatedBy, &lu, &exp); err != nil {
			return nil, err
		}
		t.Role = account.Role(role)
		t.CreatedAt, _ = parseTime(at)
		t.LastUsedAt, _ = parseTime(lu)
		t.ExpiresAt = tokenExpiry(exp)
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteAPIToken removes a token; account.ErrTokenNotFound if there was none.
func (s *Store) DeleteAPIToken(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return account.ErrTokenNotFound
	}
	return nil
}

func (s *Store) LookupAPIToken(ctx context.Context, hash string) (account.APIToken, bool, error) {
	var t account.APIToken
	var role, at, lu, exp string
	err := s.db.QueryRowContext(ctx, `SELECT id, name, role, created_at, created_by, last_used_at, expires_at FROM api_tokens WHERE token_hash=?`, hash).
		Scan(&t.ID, &t.Name, &role, &at, &t.CreatedBy, &lu, &exp)
	if err == sql.ErrNoRows {
		return account.APIToken{}, false, nil
	}
	if err != nil {
		return account.APIToken{}, false, err
	}
	t.Role = account.Role(role)
	t.CreatedAt, _ = parseTime(at)
	t.LastUsedAt, _ = parseTime(lu)
	t.ExpiresAt = tokenExpiry(exp)
	return t, true, nil
}

func (s *Store) TouchAPIToken(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=? WHERE id=?`, ft(at), id)
	return err
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]account.AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at, username, action, detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []account.AuditEntry
	for rows.Next() {
		var e account.AuditEntry
		var at string
		if err := rows.Scan(&at, &e.Username, &e.Action, &e.Detail); err != nil {
			return nil, err
		}
		e.At, _ = parseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// tokenExpiry reads an API token's expires_at: "" is no expiry. A value that
// does not parse reads as long expired, never as "no expiry", so a damaged
// row cannot turn a limited token into a permanent one.
func tokenExpiry(s string) *time.Time {
	if s == "" {
		return nil
	}
	if t, err := parseTime(s); err == nil {
		return &t
	}
	t := time.Unix(0, 0).UTC()
	return &t
}
