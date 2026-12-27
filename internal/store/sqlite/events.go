package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// AppendEvents inserts change events (append-only) in one transaction. Every
// event in one call shares a recorded time (now, unless the event sets its
// own), which is what groups events reported together.
func (s *Store) AppendEvents(ctx context.Context, evs []entity.Event) error {
	if len(evs) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := appendEvents(ctx, tx, evs); err != nil {
		return err
	}
	return tx.Commit()
}

func appendEvents(ctx context.Context, tx *sql.Tx, evs []entity.Event) error {
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO events (at, kind, stable_id, message, old_value, new_value, recorded_at, cause, target) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	now := time.Now()
	for _, e := range evs {
		rec := e.RecordedAt
		if rec.IsZero() {
			rec = now
		}
		at := e.At
		if at.IsZero() {
			at = rec
		}
		if _, err := stmt.ExecContext(ctx, ft(at), e.Kind, e.StableID, e.Message, e.Old, e.New, ft(rec), e.Cause, e.Target); err != nil {
			return err
		}
	}
	return nil
}

// ListEvents returns change events per the filter. With SinceID > 0 it returns
// events with a higher id in ASCENDING id order (incremental sync); otherwise it
// returns the newest first. Kinds, when non-empty, restricts to those kinds.
func (s *Store) ListEvents(ctx context.Context, f entity.EventFilter) ([]entity.Event, error) {
	limit := f.Limit
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	var (
		where []string
		args  []any
	)
	if f.SinceID > 0 {
		where = append(where, "id > ?")
		args = append(args, f.SinceID)
	}
	if len(f.Kinds) > 0 {
		ph := make([]string, len(f.Kinds))
		for i, k := range f.Kinds {
			ph[i] = "?"
			args = append(args, k)
		}
		where = append(where, "kind IN ("+strings.Join(ph, ",")+")")
	}
	where, args = visibleEvents(where, args, f.ExcludeStableIDs, f.HideHiddenExclusions)
	q := `SELECT ` + eventCols + ` FROM events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	// Ascending for cursor sync (stable forward progress); newest-first otherwise.
	if f.SinceID > 0 {
		q += " ORDER BY id ASC"
	} else {
		q += " ORDER BY id DESC"
	}
	q += " LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

const eventCols = `id, at, kind, stable_id, message, old_value, new_value, recorded_at, cause, target`

func scanEvents(rows *sql.Rows) ([]entity.Event, error) {
	var out []entity.Event
	for rows.Next() {
		var e entity.Event
		var at, rec string
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.StableID, &e.Message, &e.Old, &e.New, &rec, &e.Cause, &e.Target); err != nil {
			return nil, err
		}
		e.At, _ = parseTime(at)
		e.RecordedAt, _ = parseTime(rec)
		out = append(out, e)
	}
	return out, rows.Err()
}

// exclusionKinds are the stored event kinds about an exclusion; Target is the
// exclusion's target.
var exclusionKinds = []any{entity.EventExclusionAdded, entity.EventExclusionRemoved, entity.EventExclusionApproved,
	entity.EventExclusionEnded, entity.EventExclusionRenewed}

// visibleEvents adds the conditions that keep a reader from events about
// devices hidden from them: the subjects they may not see, and exclusions
// whose reach is hidden. With hideHidden (a viewer), an exclusion event whose
// target is one of those subjects is left out too, whatever its reach: it
// names the hidden device (2.0 U5).
func visibleEvents(where []string, args []any, exclude []string, hideHidden bool) ([]string, []any) {
	marks := func(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }
	// The hidden set goes as one JSON parameter: it can hold more subjects
	// than SQLite takes bound parameters.
	list := jsonList(exclude)
	if len(exclude) > 0 {
		where = append(where, "stable_id NOT IN (SELECT value FROM json_each(?))")
		args = append(args, list)
	}
	if hideHidden {
		where = append(where, "NOT (kind IN ("+marks(len(exclusionKinds))+") AND new_value = ?)")
		args = append(args, exclusionKinds...)
		args = append(args, string(entity.ReachHidden))
		if len(exclude) > 0 {
			where = append(where, "NOT (kind IN ("+marks(len(exclusionKinds))+") AND target IN (SELECT value FROM json_each(?)))")
			args = append(args, exclusionKinds...)
			args = append(args, list)
		}
	}
	return where, args
}

// summaryWhere is the window and visibility a change summary covers.
func summaryWhere(f entity.EventSummaryFilter) ([]string, []any) {
	var (
		where []string
		args  []any
	)
	if f.AfterID > 0 {
		where = append(where, "id > ?")
		args = append(args, f.AfterID)
	} else if !f.Since.IsZero() {
		where = append(where, "recorded_at >= ?")
		args = append(args, ft(f.Since))
	}
	if f.UpToID > 0 {
		where = append(where, "id <= ?")
		args = append(args, f.UpToID)
	}
	if len(f.Kinds) > 0 {
		where = append(where, "kind IN ("+strings.TrimSuffix(strings.Repeat("?,", len(f.Kinds)), ",")+")")
		for _, k := range f.Kinds {
			args = append(args, k)
		}
	}
	return visibleEvents(where, args, f.ExcludeStableIDs, f.HideHiddenExclusions)
}

func whereSQL(where []string) string {
	if len(where) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(where, " AND ")
}

// batchExpr groups events reported together: same cause, same recorded time.
const batchExpr = `CASE WHEN cause = '' THEN '' ELSE recorded_at END`

// SummarizeEvents counts the events in a window by kind, cause and batch,
// and returns the newest PerGroup events of each, and the newest event id
// the reader may see. Both are bounded by the
// table, which PruneEvents caps; the events returned are bounded by the
// number of kinds and batches times PerGroup.
func (s *Store) SummarizeEvents(ctx context.Context, f entity.EventSummaryFilter) (entity.EventSummary, error) {
	var out entity.EventSummary
	// The newest event the reader may see, whatever the window: the cursor
	// to mark seen. An event about a hidden device must not move it, or the
	// cursor would say that something the reader cannot see happened.
	vw, va := visibleEvents(nil, nil, f.ExcludeStableIDs, f.HideHiddenExclusions)
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM events`+whereSQL(vw), va...).Scan(&out.MaxID); err != nil {
		return out, fmt.Errorf("sqlite: events max id: %w", err)
	}
	// The counts and events stop at the cursor, so a page that continues
	// this summary (PageEvents with UpToID set to it) sees the same events.
	if f.UpToID <= 0 || f.UpToID > out.MaxID {
		f.UpToID = out.MaxID
	}
	where, args := summaryWhere(f)
	rows, err := s.db.QueryContext(ctx, `SELECT kind, cause, `+batchExpr+` AS batch, COUNT(*) FROM events`+
		whereSQL(where)+` GROUP BY kind, cause, batch ORDER BY kind, cause, batch`, args...)
	if err != nil {
		return out, fmt.Errorf("sqlite: summarize events: %w", err)
	}
	for rows.Next() {
		var c entity.EventCount
		if err := rows.Scan(&c.Kind, &c.Cause, &c.Batch, &c.Count); err != nil {
			rows.Close()
			return out, err
		}
		out.Counts = append(out.Counts, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	if len(out.Counts) > 0 {
		sw := append(slices.Clone(where), "cause = ''")
		rows, err = s.db.QueryContext(ctx, `SELECT DISTINCT kind, COALESCE(NULLIF(stable_id, ''), target, '') FROM events`+
			whereSQL(sw)+` ORDER BY 1, 2`, args...)
		if err != nil {
			return out, fmt.Errorf("sqlite: summarize event subjects: %w", err)
		}
		for rows.Next() {
			var e entity.EventSubject
			if err := rows.Scan(&e.Kind, &e.Subject); err != nil {
				rows.Close()
				return out, err
			}
			out.Subjects = append(out.Subjects, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}
	if f.PerGroup <= 0 || len(out.Counts) == 0 {
		return out, nil
	}
	q := `SELECT ` + eventCols + ` FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY kind, cause, ` + batchExpr +
		` ORDER BY id DESC) AS rn FROM events` + whereSQL(where) + `) WHERE rn <= ? ORDER BY id DESC`
	rows, err = s.db.QueryContext(ctx, q, append(args, f.PerGroup)...)
	if err != nil {
		return out, fmt.Errorf("sqlite: summarize events: %w", err)
	}
	defer rows.Close()
	out.Events, err = scanEvents(rows)
	return out, err
}

// PageEvents returns one page of a summary window's events with the given
// cause and batch, newest first: the rest of a group the summary capped.
// The filter's Kinds says which kinds the group holds. With UpToID set to the
// summary's cursor the pages are stable: an event recorded since is not on
// them, so it cannot push an item already shown onto the next page.
func (s *Store) PageEvents(ctx context.Context, f entity.EventSummaryFilter, cause, batch string, offset, limit int) ([]entity.Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	where, args := summaryWhere(f)
	where = append(where, "cause = ?", batchExpr+" = ?")
	args = append(args, cause, batch, limit, offset)
	rows, err := s.db.QueryContext(ctx, `SELECT `+eventCols+` FROM events`+whereSQL(where)+` ORDER BY id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: page events: %w", err)
	}
	defer rows.Close()
	return scanEvents(rows)
}

// ChangesSeen returns where a user last looked at the changes view: the
// newest event id they were shown and when. found is false for a user who
// never has.
func (s *Store) ChangesSeen(ctx context.Context, userID int64) (eventID int64, at time.Time, found bool, err error) {
	var seen string
	err = s.db.QueryRowContext(ctx, `SELECT event_id, seen_at FROM user_changes_seen WHERE user_id = ?`, userID).Scan(&eventID, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, time.Time{}, false, nil
	}
	if err != nil {
		return 0, time.Time{}, false, fmt.Errorf("sqlite: changes seen: %w", err)
	}
	at, _ = parseTime(seen)
	return eventID, at, true, nil
}

// SetChangesSeen records that a user looked at the changes view up to
// eventID. It never moves backward: an older tab marking what it showed
// cannot bring back changes a newer one already cleared.
func (s *Store) SetChangesSeen(ctx context.Context, userID, eventID int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO user_changes_seen (user_id, event_id, seen_at) VALUES (?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET event_id = excluded.event_id, seen_at = excluded.seen_at
		WHERE excluded.event_id >= user_changes_seen.event_id`,
		userID, eventID, ft(at))
	if err != nil {
		return fmt.Errorf("sqlite: set changes seen: %w", err)
	}
	return nil
}

// CountEvents returns the number of rows in the change history.
func (s *Store) CountEvents(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&n)
	return n, err
}

// PruneEvents keeps exactly the most recent `keep` events (by id) and deletes
// the rest — a hard bound on the table for a long-running instance.
func (s *Store) PruneEvents(ctx context.Context, keep int) (int64, error) {
	if keep <= 0 {
		return 0, nil
	}
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?)`, keep)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
