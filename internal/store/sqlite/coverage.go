package sqlite

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// RecordCoverage replaces the current rule coverage counts (2.0 E6). Every row
// is zeroed first, so a rule that stopped firing keeps its last_fired time and
// reads zero hosts; last_fired only ever moves forward.
func (s *Store) RecordCoverage(ctx context.Context, firings []entity.Firing) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin coverage: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit
	if _, err := tx.ExecContext(ctx, `UPDATE rule_coverage SET hosts = 0, decided = 0`); err != nil {
		return fmt.Errorf("sqlite: reset coverage: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO rule_coverage (kind, id, hosts, decided, last_fired)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (kind, id) DO UPDATE SET
			hosts = excluded.hosts,
			decided = excluded.decided,
			last_fired = CASE
				WHEN rule_coverage.last_fired IS NULL THEN excluded.last_fired
				WHEN excluded.last_fired IS NULL THEN rule_coverage.last_fired
				WHEN excluded.last_fired > rule_coverage.last_fired THEN excluded.last_fired
				ELSE rule_coverage.last_fired END`)
	if err != nil {
		return fmt.Errorf("sqlite: prepare coverage: %w", err)
	}
	defer stmt.Close()
	for _, f := range firings {
		var last any
		if f.LastFired != nil && !f.LastFired.IsZero() {
			last = ft(*f.LastFired)
		}
		if _, err := stmt.ExecContext(ctx, f.Kind, f.ID, f.Hosts, f.Decided, last); err != nil {
			return fmt.Errorf("sqlite: record coverage: %w", err)
		}
	}
	return tx.Commit()
}

// ListCoverage returns every rule and probe that has ever fired.
func (s *Store) ListCoverage(ctx context.Context) ([]entity.Firing, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, id, hosts, decided, last_fired FROM rule_coverage ORDER BY kind, id`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list coverage: %w", err)
	}
	defer rows.Close()
	var out []entity.Firing
	for rows.Next() {
		var f entity.Firing
		var last *string
		if err := rows.Scan(&f.Kind, &f.ID, &f.Hosts, &f.Decided, &last); err != nil {
			return nil, err
		}
		if last != nil {
			if t, err := parseTime(*last); err == nil && !t.IsZero() {
				f.LastFired = &t
			}
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AppendCollectorSample records one completed collection cycle.
func (s *Store) AppendCollectorSample(ctx context.Context, cs entity.CollectorSample) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO collector_samples (collector, at, count) VALUES (?, ?, ?)`,
		cs.Collector, ft(cs.At), cs.Count)
	if err != nil {
		return fmt.Errorf("sqlite: append collector sample: %w", err)
	}
	return nil
}

// ListCollectorSamples returns samples at or after since, oldest first.
func (s *Store) ListCollectorSamples(ctx context.Context, since time.Time) ([]entity.CollectorSample, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT collector, at, count FROM collector_samples
		WHERE at >= ? ORDER BY at, rowid`, ft(since))
	if err != nil {
		return nil, fmt.Errorf("sqlite: list collector samples: %w", err)
	}
	defer rows.Close()
	var out []entity.CollectorSample
	for rows.Next() {
		var cs entity.CollectorSample
		var at string
		if err := rows.Scan(&cs.Collector, &at, &cs.Count); err != nil {
			return nil, err
		}
		if t, err := parseTime(at); err == nil {
			cs.At = t
		}
		out = append(out, cs)
	}
	return out, rows.Err()
}

// PruneCollectorSamples deletes samples older than before.
func (s *Store) PruneCollectorSamples(ctx context.Context, before time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM collector_samples WHERE at < ?`, ft(before)); err != nil {
		return fmt.Errorf("sqlite: prune collector samples: %w", err)
	}
	return nil
}

// CollectorsForSubjects returns the distinct collector ids that wrote an
// observation about any of subjects at or after since. The subject index makes
// this a handful of index lookups; it runs only for a host about to be
// reported offline while a collector is in collapse.
func (s *Store) CollectorsForSubjects(ctx context.Context, subjects []string, since time.Time) ([]string, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(subjects)+1)
	for _, sub := range subjects {
		args = append(args, sub)
	}
	args = append(args, ft(since))
	q := `SELECT DISTINCT collector_id FROM observations WHERE subject IN (?` +
		strings.Repeat(",?", len(subjects)-1) + `) AND observed_at >= ? ORDER BY collector_id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: collectors for subjects: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
