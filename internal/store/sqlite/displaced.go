package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/breed007/Tessera/internal/entity"
)

// insertDisplaced writes the displaced verdicts of a snapshot (2.0 E7) inside
// ReplaceEntities' transaction, after the table has been cleared.
func insertDisplaced(ctx context.Context, tx *sql.Tx, ds []entity.Displaced) error {
	for _, d := range ds {
		if _, err := tx.ExecContext(ctx, `INSERT INTO displaced_verdicts
			(host_id, stable_id, attribute, manual, manual_at, value, source, confidence, rules)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.HostID, d.StableID, d.Attribute, d.Manual, ft(d.ManualAt),
			d.Value, d.Source, d.Confidence, strings.Join(d.Rules, ",")); err != nil {
			return fmt.Errorf("sqlite: insert displaced verdict: %w", err)
		}
	}
	return nil
}

func (s *Store) loadDisplaced(ctx context.Context) ([]entity.Displaced, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_id, stable_id, attribute, manual, manual_at, value, source, confidence, rules
		FROM displaced_verdicts ORDER BY host_id, attribute`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Displaced
	for rows.Next() {
		var d entity.Displaced
		var at, rules string
		if err := rows.Scan(&d.HostID, &d.StableID, &d.Attribute, &d.Manual, &at, &d.Value, &d.Source, &d.Confidence, &rules); err != nil {
			return nil, err
		}
		d.ManualAt, _ = parseTime(at)
		if rules != "" {
			d.Rules = strings.Split(rules, ",")
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
