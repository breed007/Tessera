package account

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Preferences are one user's interface settings (docs/design-2.0.md §4). They
// live on the account, not in the browser, so a choice follows the user from
// one browser to the next. The browser keeps a copy only for the first paint
// and for the pages shown before sign-in.
//
// Each field is a closed set of words rather than a free value: the UI maps
// each word to a token set, and anything else would be a theme the design
// never checked for contrast.
type Preferences struct {
	Appearance string `json:"appearance"` // light | dark | system
	TextSize   string `json:"text_size"`  // default | large
	Density    string `json:"density"`    // comfortable | compact
	// UpdatedAt is nil until the user first saves a choice. The UI uses that to
	// tell "never chosen" from "chose the defaults": a choice made on the sign-in
	// page is carried onto the account only when the account has none yet.
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// PreferencesPatch is a partial update; a nil field is left unchanged, so the
// appearance switch can send one field without knowing the other two.
type PreferencesPatch struct {
	Appearance *string `json:"appearance"`
	TextSize   *string `json:"text_size"`
	Density    *string `json:"density"`
}

var (
	appearances = []string{"light", "dark", "system"}
	textSizes   = []string{"default", "large"}
	densities   = []string{"comfortable", "compact"}

	// ErrInvalidPreference marks a value outside the allowed set.
	ErrInvalidPreference = errors.New("invalid preference")
	// ErrNoUser means the caller is not a stored user (an API token, or the
	// insecure open mode), so there is no account to keep preferences on.
	ErrNoUser = errors.New("preferences belong to a signed-in user")
)

// DefaultPreferences is what a user who has never chosen sees. System
// appearance follows the browser's prefers-color-scheme.
func DefaultPreferences() Preferences {
	return Preferences{Appearance: "system", TextSize: "default", Density: "comfortable"}
}

func oneOf(field, v string, allowed []string) error {
	for _, a := range allowed {
		if v == a {
			return nil
		}
	}
	return fmt.Errorf("%w: %s must be one of %v", ErrInvalidPreference, field, allowed)
}

// Validate reports the first field outside its allowed set.
func (p Preferences) Validate() error {
	if err := oneOf("appearance", p.Appearance, appearances); err != nil {
		return err
	}
	if err := oneOf("text_size", p.TextSize, textSizes); err != nil {
		return err
	}
	return oneOf("density", p.Density, densities)
}

// Preferences returns the user's saved preferences, or the defaults when the
// user has saved none or is not a stored user.
func (m *Manager) Preferences(ctx context.Context, username string) (Preferences, error) {
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil {
		return Preferences{}, err
	}
	if !ok {
		return DefaultPreferences(), nil
	}
	p, found, err := m.store.UserPreferences(ctx, u.ID)
	if err != nil {
		return Preferences{}, err
	}
	if !found {
		return DefaultPreferences(), nil
	}
	return p, nil
}

// SetPreferences applies a patch to the user's own preferences and records the
// change in the audit trail, as every other change to an account is. The whole
// result is validated, so a stored row can never hold a value the UI cannot map.
//
// An empty patch is refused rather than treated as a save: it would stamp
// updated_at and mark the defaults as chosen without anyone choosing them. A
// patch that matches what is already saved changes nothing, so it is neither
// written nor audited.
func (m *Manager) SetPreferences(ctx context.Context, username string, patch PreferencesPatch) (Preferences, error) {
	if patch.Appearance == nil && patch.TextSize == nil && patch.Density == nil {
		return Preferences{}, fmt.Errorf("%w: give at least one of appearance, text_size, density", ErrInvalidPreference)
	}
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil {
		return Preferences{}, err
	}
	if !ok {
		return Preferences{}, ErrNoUser
	}
	p, found, err := m.store.UserPreferences(ctx, u.ID)
	if err != nil {
		return Preferences{}, err
	}
	if !found {
		p = DefaultPreferences()
	}
	before := p
	if patch.Appearance != nil {
		p.Appearance = *patch.Appearance
	}
	if patch.TextSize != nil {
		p.TextSize = *patch.TextSize
	}
	if patch.Density != nil {
		p.Density = *patch.Density
	}
	if err := p.Validate(); err != nil {
		return Preferences{}, err
	}
	if found && p.Appearance == before.Appearance && p.TextSize == before.TextSize && p.Density == before.Density {
		return p, nil
	}
	now := m.now().UTC()
	p.UpdatedAt = &now
	if err := m.store.SetUserPreferences(ctx, u.ID, p); err != nil {
		return Preferences{}, err
	}
	_ = m.store.Audit(ctx, u.Username, "user.preferences",
		fmt.Sprintf("appearance=%s text_size=%s density=%s", p.Appearance, p.TextSize, p.Density))
	return p, nil
}

// UserID returns the stored id of a user, for state kept per user outside
// the account package (where the user last looked at the changes view).
// found is false for a name with no account behind it.
func (m *Manager) UserID(ctx context.Context, username string) (id int64, found bool, err error) {
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil || !ok {
		return 0, false, err
	}
	return u.ID, true, nil
}
