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
//
// The change history records the addition in the same transaction (2.0 U4),
// whoever made it: an operator, the controller sync or the decoy heuristic.
func (s *Store) AddExclusion(ctx context.Context, e entity.Exclusion) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	res, err := tx.ExecContext(ctx, `INSERT INTO exclusions
		(target, kind, reach, reason, origin, created_at, created_by, expires_at, approved_at, approved_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Target, string(e.Kind), string(e.Reach), e.Reason, string(e.Origin), ft(e.CreatedAt), e.CreatedBy,
		optTime(e.ExpiresAt), optTime(e.ApprovedAt), e.ApprovedBy)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := appendEvents(ctx, tx, []entity.Event{exclusionEvent(entity.EventExclusionAdded, e)}); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// DeleteExclusion removes one exclusion; store.ErrNotFound when absent. The
// change history records the removal in the same transaction.
func (s *Store) DeleteExclusion(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	e, err := scanExclusion(tx.QueryRowContext(ctx, `SELECT `+exclusionCols+` FROM exclusions WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM exclusions WHERE id = ?`, id); err != nil {
		return err
	}
	if err := appendEvents(ctx, tx, []entity.Event{exclusionEvent(entity.EventExclusionRemoved, e)}); err != nil {
		return err
	}
	return tx.Commit()
}

// exclusionEvent is the change-history row for an exclusion: Target is its
// target, Old its origin and New its reach, so a reader can leave out the
// hidden ones without parsing the message.
func exclusionEvent(kind string, e entity.Exclusion) entity.Event {
	verb := map[string]string{
		entity.EventExclusionAdded:    "Exclusion added",
		entity.EventExclusionRemoved:  "Exclusion removed",
		entity.EventExclusionApproved: "Suggested exclusion approved",
		entity.EventExclusionEnded:    "Exclusion ended early",
		entity.EventExclusionRenewed:  "Exclusion renewed",
	}[kind]
	msg := verb + ": " + e.Target + " (" + string(e.Reach) + ")"
	if e.Reason != "" {
		msg += ", " + e.Reason
	}
	return entity.Event{Kind: kind, Target: e.Target, Old: string(e.Origin), New: string(e.Reach), Message: msg}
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

// UpdateExclusion sets an exclusion's reason and expiry in place, in one
// statement, so the row is never absent while it changes. A nil expiry means
// the exclusion stays in effect until removed. When event names a kind
// (entity.EventExclusionEnded or EventExclusionRenewed), the change history
// records it in the same transaction. store.ErrNotFound when absent.
func (s *Store) UpdateExclusion(ctx context.Context, id int64, reason string, expires *time.Time, event string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	res, err := tx.ExecContext(ctx, `UPDATE exclusions SET reason = ?, expires_at = ? WHERE id = ?`, reason, optTime(expires), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if event != "" {
		e, err := scanExclusion(tx.QueryRowContext(ctx, `SELECT `+exclusionCols+` FROM exclusions WHERE id = ?`, id))
		if err != nil {
			return err
		}
		ev := exclusionEvent(event, e)
		if event == entity.EventExclusionEnded && expires != nil {
			// The event and the exclusion's expiry carry the same instant,
			// so the changes view can tell this end from a natural expiry.
			ev.At, ev.RecordedAt = *expires, *expires
		}
		if err := appendEvents(ctx, tx, []entity.Event{ev}); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ApproveExclusion marks a pending suggestion approved. store.ErrNotFound when
// no pending suggestion has that id.
func (s *Store) ApproveExclusion(ctx context.Context, id int64, by string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	res, err := tx.ExecContext(ctx, `UPDATE exclusions SET approved_at = ?, approved_by = ?
		WHERE id = ? AND origin = ? AND approved_at = ''`, ft(at), by, id, string(entity.OriginSuggested))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	e, err := scanExclusion(tx.QueryRowContext(ctx, `SELECT `+exclusionCols+` FROM exclusions WHERE id = ?`, id))
	if err != nil {
		return err
	}
	if err := appendEvents(ctx, tx, []entity.Event{exclusionEvent(entity.EventExclusionApproved, e)}); err != nil {
		return err
	}
	return tx.Commit()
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
