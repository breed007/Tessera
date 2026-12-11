package sqlite

import (
	"context"
	"fmt"

	"github.com/breed007/Tessera/internal/redact"
)

// scrubCollectorErrors removes credentials from collector error text already
// in the change history (2.0 U6). Before collector errors were redacted at
// the source, an unreachable DNS server's event could carry its API token in
// a quoted URL. It rewrites only rows whose text changes, so after the first
// run it reads a few rows and writes none; Migrate runs it every start, which
// also covers a database restored from an older backup.
func (s *Store) scrubCollectorErrors(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, message, old_value, new_value FROM events
		WHERE kind LIKE 'collector\_%' ESCAPE '\'
		  AND (message LIKE '%://%' OR old_value LIKE '%://%' OR new_value LIKE '%://%')`)
	if err != nil {
		return fmt.Errorf("sqlite: scrub collector errors: %w", err)
	}
	type row struct {
		id            int64
		msg, old, new string
	}
	var dirty []row
	for rows.Next() {
		var x row
		if err := rows.Scan(&x.id, &x.msg, &x.old, &x.new); err != nil {
			rows.Close()
			return fmt.Errorf("sqlite: scrub collector errors: %w", err)
		}
		c := row{x.id, redact.Text(x.msg), redact.Text(x.old), redact.Text(x.new)}
		if c != x {
			dirty = append(dirty, c)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlite: scrub collector errors: %w", err)
	}
	for _, x := range dirty {
		if _, err := s.db.ExecContext(ctx, `UPDATE events SET message = ?, old_value = ?, new_value = ? WHERE id = ?`,
			x.msg, x.old, x.new, x.id); err != nil {
			return fmt.Errorf("sqlite: scrub collector errors: %w", err)
		}
	}
	return nil
}
