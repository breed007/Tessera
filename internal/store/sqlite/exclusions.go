package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/store"
)

const exclusionCols = `id, target, kind, reach, reason, origin, created_at, created_by,
	expires_at, approved_at, approved_by, resolved, resolved_at`

// ListExclusions returns every exclusion, oldest first, including expired and
// pending ones: what applies is decided by the reader, at the time it reads.
func (s *Store) ListExclusions(ctx context.Context) ([]entity.Exclusion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+exclusionCols+` FROM exclusions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Exclusion
	for rows.Next() {
		e, err := scanExclusion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetExclusion returns one exclusion by id, or store.ErrNotFound.
func (s *Store) GetExclusion(ctx context.Context, id int64) (entity.Exclusion, error) {
	e, err := scanExclusion(s.db.QueryRowContext(ctx, `SELECT `+exclusionCols+` FROM exclusions WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return entity.Exclusion{}, store.ErrNotFound
	}
	return e, err
}

// AddExclusion inserts e and returns its id. ID, approval and resolution
// fields in e are ignored except ApprovedAt/ApprovedBy, which a caller sets
// only when creating an already-approved suggestion: a test, or the decoy
// heuristic under auto_exclude_suspected_decoys.
func (s *Store) AddExclusion(ctx context.Context, e entity.Exclusion) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO exclusions
		(target, kind, reach, reason, origin, created_at, created_by, expires_at, approved_at, approved_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Target, string(e.Kind), string(e.Reach), e.Reason, string(e.Origin), ft(e.CreatedAt), e.CreatedBy,
		optTime(e.ExpiresAt), optTime(e.ApprovedAt), e.ApprovedBy)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteExclusion removes one exclusion; store.ErrNotFound when absent.
func (s *Store) DeleteExclusion(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM exclusions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// ClearExclusionExpiry removes an exclusion's expiry in place, so it stays in
// effect until deleted. One statement: the row is never absent, so the
// address it covers is never left open to probing. store.ErrNotFound when
// absent.
func (s *Store) ClearExclusionExpiry(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE exclusions SET expires_at = '' WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// ApproveExclusion marks a pending suggestion approved. store.ErrNotFound when
// no pending suggestion has that id.
func (s *Store) ApproveExclusion(ctx context.Context, id int64, by string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE exclusions SET approved_at = ?, approved_by = ?
		WHERE id = ? AND origin = ? AND approved_at = ''`, ft(at), by, id, string(entity.OriginSuggested))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// SetExclusionResolved records the addresses an FQDN target resolved to.
func (s *Store) SetExclusionResolved(ctx context.Context, id int64, addrs []string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE exclusions SET resolved = ?, resolved_at = ? WHERE id = ?`,
		strings.Join(addrs, ","), ft(at), id)
	return err
}

type rowScanner interface{ Scan(dest ...any) error }

func scanExclusion(r rowScanner) (entity.Exclusion, error) {
	var e entity.Exclusion
	var kind, reach, origin, created, expires, approved, resolved, resolvedAt string
	if err := r.Scan(&e.ID, &e.Target, &kind, &reach, &e.Reason, &origin, &created, &e.CreatedBy,
		&expires, &approved, &e.ApprovedBy, &resolved, &resolvedAt); err != nil {
		return e, err
	}
	e.Kind, e.Reach, e.Origin = entity.TargetKind(kind), entity.Reach(reach), entity.Origin(origin)
	e.CreatedAt, _ = parseTime(created)
	e.ExpiresAt = parseOptTime(expires)
	e.ApprovedAt = parseOptTime(approved)
	e.ResolvedAt = parseOptTime(resolvedAt)
	if resolved != "" {
		e.Resolved = strings.Split(resolved, ",")
	}
	return e, nil
}

func optTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return ft(*t)
}

func parseOptTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := parseTime(s)
	if err != nil {
		return nil
	}
	return &t
}
