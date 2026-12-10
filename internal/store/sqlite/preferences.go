package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/breed007/Tessera/internal/account"
)

// UserPreferences returns a user's saved interface preferences; found is false
// when the user has never saved any.
func (s *Store) UserPreferences(ctx context.Context, userID int64) (account.Preferences, bool, error) {
	var p account.Preferences
	var updated string
	err := s.db.QueryRowContext(ctx, `
		SELECT appearance, text_size, density, updated_at FROM user_preferences WHERE user_id = ?`, userID).
		Scan(&p.Appearance, &p.TextSize, &p.Density, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return account.Preferences{}, false, nil
	}
	if err != nil {
		return account.Preferences{}, false, fmt.Errorf("sqlite: user preferences: %w", err)
	}
	if t, terr := parseTime(updated); terr == nil {
		p.UpdatedAt = &t
	}
	return p, true, nil
}

// SetUserPreferences stores a user's preferences, replacing any saved before.
func (s *Store) SetUserPreferences(ctx context.Context, userID int64, p account.Preferences) error {
	updated := time.Now()
	if p.UpdatedAt != nil {
		updated = *p.UpdatedAt
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO user_preferences (user_id, appearance, text_size, density, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET
			appearance = excluded.appearance, text_size = excluded.text_size,
			density = excluded.density, updated_at = excluded.updated_at`,
		userID, p.Appearance, p.TextSize, p.Density, ft(updated))
	if err != nil {
		return fmt.Errorf("sqlite: set user preferences: %w", err)
	}
	return nil
}
