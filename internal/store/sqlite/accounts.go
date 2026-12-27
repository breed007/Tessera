package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/account"
)

// This file implements account.Store (§M10): users, sessions, and audit.

func (s *Store) CreateUser(ctx context.Context, u account.User) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)`,
		u.Username, u.PasswordHash, string(u.Role), ft(u.CreatedAt), ft(u.UpdatedAt))
	if isUniqueUsername(err) {
		return 0, account.ErrUserExists
	}
	if err != nil {
		return 0, fmt.Errorf("sqlite: create user: %w", err)
	}
	return res.LastInsertId()
}

func scanUser(row interface{ Scan(...any) error }) (account.User, error) {
	var u account.User
	var role, created, updated string
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &created, &updated, &u.TOTPSecret, &u.TOTPLastStep); err != nil {
		return account.User{}, err
	}
	u.Role = account.Role(role)
	u.CreatedAt, _ = parseTime(created)
	u.UpdatedAt, _ = parseTime(updated)
	u.TwoStep = u.TOTPSecret != ""
	return u, nil
}

const userCols = `id, username, password_hash, role, created_at, updated_at, totp_secret, totp_last_step`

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
	if isUniqueUsername(err) {
		return account.ErrUserExists
	}
	return err
}

// isUniqueUsername reports whether err is the users.username UNIQUE
// constraint: two requests that both found a name free, and the second lost.
func isUniqueUsername(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed: users.username")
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

// ── two-step sign-in ─────────────────────────────────────────────────────────
//
// The TOTP secret arrives sealed (account.Manager encrypts it with the master
// key) and recovery codes arrive hashed, so nothing here is usable as it sits.

// EnableTOTP turns two-step sign-in on for an account in one transaction: the
// sealed secret, the time step its confirming code used (so that code cannot
// sign in again), and a fresh set of recovery code hashes in place of any old
// ones.
func (s *Store) EnableTOTP(ctx context.Context, userID int64, sealed string, lastStep int64, codeHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = ?, totp_last_step = MAX(totp_last_step, ?) WHERE id = ?`, sealed, lastStep, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return account.ErrUserNotFound
	}
	if err := replaceRecoveryCodes(ctx, tx, userID, codeHashes); err != nil {
		return err
	}
	return tx.Commit()
}

// DisableTOTP clears an account's secret and recovery codes. The last
// accepted step is kept: it only ever moves forward.
func (s *Store) DisableTOTP(ctx context.Context, userID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = '' WHERE id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimTOTPStep records that a code for this time step was accepted. It
// reports false when this step, or a later one, was already used: the check
// and the write are one statement, so two requests racing with the same code
// cannot both win.
func (s *Store) ClaimTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ? AND totp_secret != ''`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReplaceRecoveryCodes swaps an account's recovery codes for a new set.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID int64, codeHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceRecoveryCodes(ctx, tx, userID, codeHashes); err != nil {
		return err
	}
	return tx.Commit()
}

func replaceRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64, codeHashes []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)`, userID, h); err != nil {
			return err
		}
	}
	return nil
}

// UseRecoveryCode marks an unused recovery code as used and reports whether
// there was one to mark. Like ClaimTOTPStep, the check and the write are one
// statement, so a code works once even under concurrent requests.
func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, codeHash string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE id = (
		SELECT id FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at = '' LIMIT 1)`, ft(at), userID, codeHash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecoveryCodesLeft counts an account's unused recovery codes.
func (s *Store) RecoveryCodesLeft(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM recovery_codes WHERE user_id = ? AND used_at = ''`, userID).Scan(&n)
	return n, err
}

// ── sessions ─────────────────────────────────────────────────────────────────
//
// The store only ever sees the SHA-256 of a session token (account.Manager
// hashes it), so the table holds nothing a copy of the database could sign in
// with.

// CreateSession stores a session; twoStep records that it passed the code
// step of two-step sign-in.
func (s *Store) CreateSession(ctx context.Context, tokenHash string, userID int64, username string, role account.Role, expires time.Time, twoStep bool) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, username, role, expires_at, two_step) VALUES (?, ?, ?, ?, ?, ?)`,
		tokenHash, userID, username, string(role), ft(expires), boolInt(twoStep))
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// MarkSessionTwoStep records that a session has passed two-step sign-in:
// the session that turned it on keeps working.
func (s *Store) MarkSessionTwoStep(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET two_step = 1 WHERE token_hash = ?`, tokenHash)
	return err
}

// Session returns the account id a live session belongs to and whether it
// passed two-step sign-in.
func (s *Store) Session(ctx context.Context, tokenHash string) (int64, bool, bool, error) {
	var userID int64
	var expires string
	var twoStep int
	err := s.db.QueryRowContext(ctx, `SELECT user_id, expires_at, two_step FROM sessions WHERE token_hash = ?`, tokenHash).
		Scan(&userID, &expires, &twoStep)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, false, nil
	}
	if err != nil {
		return 0, false, false, err
	}
	exp, _ := parseTime(expires)
	if time.Now().After(exp) {
		_ = s.DeleteSession(ctx, tokenHash)
		return 0, false, false, nil
	}
	return userID, twoStep == 1, true, nil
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
