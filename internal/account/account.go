// Package account provides multi-user accounts with roles and cookie sessions
// (§M10). Three roles: admin (full control incl. settings/credentials, users,
// tokens, restore), operator (inventory curation only), and viewer (read-only).
// Passwords are bcrypt-hashed; sessions are random tokens stored server-side and
// re-validated against the live user on every request, so a role change or a
// deletion takes effect immediately.
package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/breed007/Tessera/internal/secret"
)

// Role is a user's permission level. Three fixed roles, deliberately not a
// permission matrix: the line between operator and admin is credential blast
// radius — Settings holds the UniFi/Proxmox/DNS credentials (and its connection
// tests will send a stored secret to a supplied URL), so curating the inventory
// must never require settings access.
type Role string

const (
	RoleAdmin    Role = "admin"    // everything, including settings/credentials, users, tokens, restore
	RoleOperator Role = "operator" // day-to-day curation; no settings, users, tokens, or bulk-forget
	RoleViewer   Role = "viewer"   // read-only (UI + reporting API tokens)
)

func ValidRole(r Role) bool { return r == RoleAdmin || r == RoleOperator || r == RoleViewer }

// CanEdit reports whether the role may mutate inventory data (annotate, merge,
// resolve conflicts, forget a device, …). Admin and operator can; viewer cannot.
func CanEdit(r Role) bool { return r == RoleAdmin || r == RoleOperator }

// User is an account. PasswordHash is never serialized to the API.
type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	Role         Role      `json:"role"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`

	// TwoStep reports whether the account has two-step sign-in set up.
	TwoStep bool `json:"two_step"`
	// TOTPSecret is the sealed authenticator key ("" when not set up) and
	// TOTPLastStep the newest time step a code was accepted for. Neither is
	// ever serialized.
	TOTPSecret   string `json:"-"`
	TOTPLastStep int64  `json:"-"`
}

// Store is the persistence the account manager needs.
type Store interface {
	CreateUser(ctx context.Context, u User) (int64, error)
	UserByName(ctx context.Context, name string) (User, bool, error)
	UserByID(ctx context.Context, id int64) (User, bool, error)
	ListUsers(ctx context.Context) ([]User, error)
	UpdateUser(ctx context.Context, u User) error
	DeleteUser(ctx context.Context, id int64) error
	CountUsers(ctx context.Context) (int, error)
	CountAdmins(ctx context.Context) (int, error)

	UserPreferences(ctx context.Context, userID int64) (Preferences, bool, error)
	SetUserPreferences(ctx context.Context, userID int64, p Preferences) error

	// Session methods take the hash of the token (sessionKey), never the
	// token: a copy of the database must not hold working sign-ins.
	// twoStep marks a session that passed the code step of two-step sign-in.
	CreateSession(ctx context.Context, tokenHash string, userID int64, username string, role Role, expires time.Time, twoStep bool) error
	Session(ctx context.Context, tokenHash string) (userID int64, twoStep bool, ok bool, err error)
	MarkSessionTwoStep(ctx context.Context, tokenHash string) error
	DeleteSession(ctx context.Context, tokenHash string) error
	DeleteSessionsForUser(ctx context.Context, userID int64, keepHash string) error
	PruneSessions(ctx context.Context, now time.Time) error

	// Two-step sign-in (2.1.0). The secret is sealed and recovery codes are
	// hashed before they reach the store.
	EnableTOTP(ctx context.Context, userID int64, sealed string, lastStep int64, codeHashes []string) error
	DisableTOTP(ctx context.Context, userID int64) error
	ClaimTOTPStep(ctx context.Context, userID, step int64) (bool, error)
	ReplaceRecoveryCodes(ctx context.Context, userID int64, codeHashes []string) error
	UseRecoveryCode(ctx context.Context, userID int64, codeHash string, at time.Time) (bool, error)
	RecoveryCodesLeft(ctx context.Context, userID int64) (int, error)

	Audit(ctx context.Context, username, action, detail string) error
	ListAudit(ctx context.Context, limit int) ([]AuditEntry, error)

	CreateAPIToken(ctx context.Context, t APIToken) (int64, error)
	ListAPITokens(ctx context.Context) ([]APIToken, error)
	DeleteAPIToken(ctx context.Context, id int64) error
	LookupAPIToken(ctx context.Context, hash string) (APIToken, bool, error)
	TouchAPIToken(ctx context.Context, id int64, at time.Time) error
}

// APIToken is a named, revocable credential for API consumers (dashboards,
// inventory sync jobs, scripts). Only the SHA-256 hash is stored; the plaintext is
// shown once at creation.
type APIToken struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Role       Role      `json:"role"`
	Hash       string    `json:"-"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by,omitempty"`
	LastUsedAt time.Time `json:"last_used_at"`
	// ExpiresAt is when the token stops working; nil means never (2.0 U7).
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// AuditEntry is one recorded action in the audit trail.
type AuditEntry struct {
	At       time.Time `json:"at"`
	Username string    `json:"username"`
	Action   string    `json:"action"`
	Detail   string    `json:"detail,omitempty"`
}

var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrLastAdmin          = errors.New("cannot remove the last admin")
	ErrUserExists         = errors.New("that user name is taken")
	ErrNoSession          = errors.New("not a user session")
	ErrUserNotFound       = errors.New("user not found")
	ErrEmptyUsername      = errors.New("username cannot be empty")
	ErrUsernameChars      = errors.New("user names cannot contain control or invisible characters, or spaces other than an ordinary space")
	ErrUsernameMarks      = errors.New("user names cannot stack more than four accents or other combining marks on one letter")
	ErrUsernameScripts    = errors.New("user names cannot mix letters from different scripts, such as Latin and Cyrillic")
	ErrUsernameLength     = fmt.Errorf("user names cannot be longer than %d characters", maxNameRunes)
	// ErrAmbiguousName is a sign-in whose password is right for more than
	// one account its name matches (signInCandidates). It counts as a failed
	// sign-in.
	ErrAmbiguousName = fmt.Errorf("%w: the user name matches more than one account", ErrInvalidCredentials)
	ErrTokenNotFound = errors.New("API token not found")
)

// Manager is the account service.
type Manager struct {
	store      Store
	sessionTTL time.Duration
	now        func() time.Time

	// setupMu serializes first-run setup so its count-then-insert is atomic.
	setupMu sync.Mutex

	// Two-step sign-in: the master key that seals authenticator keys, the
	// host name shown in authenticator apps, and pending sign-ins.
	cipher    *secret.Cipher
	hostLabel string
	ts        twoStep
}

func NewManager(store Store) *Manager {
	return &Manager{store: store, sessionTTL: 7 * 24 * time.Hour, now: time.Now}
}

// EnsureBootstrapAdmin creates the first admin from the bootstrap credentials
// (set by `tessera setup`) when no users exist yet. No-op once any user exists.
func (m *Manager) EnsureBootstrapAdmin(ctx context.Context, username, passwordHash string) error {
	n, err := m.store.CountUsers(ctx)
	if err != nil || n > 0 {
		return err
	}
	if passwordHash == "" {
		return nil // nothing to bootstrap from
	}
	if username, err = CleanUsername(username); errors.Is(err, ErrEmptyUsername) {
		return nil // nothing to bootstrap from
	} else if err != nil {
		return err
	}
	now := m.now().UTC()
	_, err = m.store.CreateUser(ctx, User{
		Username: username, Role: RoleAdmin, PasswordHash: passwordHash,
		CreatedAt: now, UpdatedAt: now,
	})
	return err
}

// CreateFirstAdmin creates the initial admin during first-run setup; it refuses
// once any account exists (so the open setup endpoint can't be abused later).
func (m *Manager) CreateFirstAdmin(ctx context.Context, username, password string) error {
	// Hashing takes tens of milliseconds, so without this lock concurrent setup
	// requests all pass the empty-table check and each becomes an admin.
	m.setupMu.Lock()
	defer m.setupMu.Unlock()

	n, err := m.store.CountUsers(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		return errors.New("already configured")
	}
	if username, err = CleanUsername(username); err != nil {
		return err
	}
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	now := m.now().UTC()
	if _, err := m.store.CreateUser(ctx, User{Username: username, Role: RoleAdmin, PasswordHash: string(hash), CreatedAt: now, UpdatedAt: now}); err != nil {
		return err
	}
	_ = m.store.Audit(ctx, username, "setup.first_admin", "")
	return nil
}

// Login verifies credentials and creates a session, returning the cookie
// token. An account that needs a second step gets ErrSecondStep and no
// session; the sign-in page uses SignIn, which carries the sign-in on to that
// step.
func (m *Manager) Login(ctx context.Context, username, password string) (string, User, error) {
	res, err := m.SignIn(ctx, username, password)
	if err != nil {
		return "", User{}, err
	}
	if res.Token == "" {
		m.endChallenge(res.Challenge)
		return "", res.User, ErrSecondStep
	}
	return res.Token, res.User, nil
}

// Session resolves a session token to its identity, re-validating against the
// live user record on every call. The session row caches the role from login
// time, so trusting it would mean a demoted user keeps their old privileges (and
// a DELETED user keeps access) until the session expires — a week of privilege
// that was supposed to be revoked. The current role always wins, and a session
// whose user no longer exists is dead.
func (m *Manager) Session(ctx context.Context, token string) (string, Role, bool) {
	if token == "" {
		return "", "", false
	}
	id, passed, ok, err := m.store.Session(ctx, sessionKey(token))
	if err != nil || !ok {
		return "", "", false
	}
	// By id, not name: a renamed account keeps its sessions, and an account
	// created later under an old name gets none of them.
	u, found, err := m.store.UserByID(ctx, id)
	if err != nil || !found {
		// Account deleted — the session dies with it.
		_ = m.store.DeleteSession(ctx, sessionKey(token))
		return "", "", false
	}
	// Two-step sign-in is required for administrators. Every way to an
	// administrator session goes through it, and every change that could
	// leave one without it (promotion, reset, restore, the upgrade to 2.1)
	// ends the account's sessions; this refuses whatever is left anyway:
	// an administrator without it, and any session that did not pass the
	// code step for an account that has it (one made by an older version
	// against this database, say).
	if u.Role == RoleAdmin && u.TOTPSecret == "" || (u.Role == RoleAdmin || u.TOTPSecret != "") && !passed {
		_ = m.store.DeleteSession(ctx, sessionKey(token))
		return "", "", false
	}
	return u.Username, u.Role, true
}

func (m *Manager) Logout(ctx context.Context, token string) error {
	return m.store.DeleteSession(ctx, sessionKey(token))
}

// LogoutOthers ends every session of the signed-in account except this one
// ("Sign out everywhere else").
func (m *Manager) LogoutOthers(ctx context.Context, token string) error {
	id, _, ok, err := m.store.Session(ctx, sessionKey(token))
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoSession
	}
	return m.store.DeleteSessionsForUser(ctx, id, sessionKey(token))
}

// CreateUser adds a user (admin action).
func (m *Manager) CreateUser(ctx context.Context, actor, username, password string, role Role) error {
	if !ValidRole(role) {
		return fmt.Errorf("invalid role %q", role)
	}
	username, err := CleanUsername(username)
	if err != nil {
		return err
	}
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if err := m.nameFree(ctx, username, 0); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	now := m.now().UTC()
	if _, err := m.store.CreateUser(ctx, User{Username: username, Role: role, PasswordHash: string(hash), CreatedAt: now, UpdatedAt: now}); err != nil {
		return err
	}
	_ = m.store.Audit(ctx, actor, "user.create", username+" ("+string(role)+")")
	return nil
}

// CleanUsername is the form a new user name is stored in: trimmed and in
// Unicode NFC. A name is refused when it is empty after trimming; when it
// holds a control, format or other default-ignorable character (a zero-width
// space, a direction mark, the Hangul filler U+3164) or a space other than
// U+0020 (a no-break space); when it mixes scripts (Latin with Cyrillic,
// say); or when one letter carries more than maxMarks combining marks. Those make names that look the same as another and are not.
// Existing names are not checked again: they sign in as they are.
func CleanUsername(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", ErrEmptyUsername
	}
	rs := []rune(name)
	for i, r := range rs {
		if emojiJoiner(rs, i) {
			continue
		}
		if unicode.In(r, unicode.Cc, unicode.Cf) || ignorable(r) ||
			r != ' ' && (unicode.IsSpace(r) || unicode.In(r, unicode.Zs)) || r == '\u2800' {
			return "", ErrUsernameChars
		}
	}
	if mixedScripts(name) {
		return "", ErrUsernameScripts
	}
	name = norm.NFC.String(name)
	if utf8.RuneCountInString(name) > maxNameRunes {
		return "", ErrUsernameLength
	}
	marks := 0
	for _, r := range name {
		if !unicode.In(r, unicode.Mn, unicode.Me) {
			marks = 0
			continue
		}
		if marks++; marks > maxMarks {
			return "", ErrUsernameMarks
		}
	}
	return name, nil
}

// maxNameRunes is the longest a new name may be, in code points after NFC
// (so at most 256 bytes). A joined emoji or a subdivision flag takes several
// code points of the 64.
const maxNameRunes = 64

// maxMarks is how many combining marks one letter may carry in a new name
// (after NFC, which folds the common accents into the letter). Vietnamese
// needs two and pointed Hebrew up to four; a stack of a dozen draws over
// the names around it.
const maxMarks = 4

// emojiJoiner reports whether rs[i] is an invisible character that is part
// of a well-formed emoji: a variation selector after a symbol ("❤️"), the
// emoji selector of a keycap ("1️⃣"), a zero-width joiner between two
// emoji ("👩‍💻"), including one whose first emoji carries a skin-tone
// modifier ("🧑🏽‍🚀"), or a tag character of a subdivision flag (the black
// flag U+1F3F4, tag characters spelling a subdivision code such as "gbeng",
// then the cancel tag U+E007F, as in the flag of England). Anywhere else
// such a character draws nothing.
func emojiJoiner(rs []rune, i int) bool {
	at := func(j int) rune {
		if j < 0 || j >= len(rs) {
			return 0
		}
		return rs[j]
	}
	keycapBase := func(r rune) bool { return r >= '0' && r <= '9' || r == '#' || r == '*' }
	// emoji is a symbol, a symbol with its presentation selector, or a
	// symbol with a skin-tone modifier.
	emoji := func(j int) bool {
		if at(j) == '\ufe0f' || emojiModifier(at(j)) {
			j--
		}
		return unicode.Is(unicode.So, at(j))
	}
	switch r := rs[i]; {
	case r == '\ufe0e', r == '\ufe0f':
		return unicode.Is(unicode.So, at(i-1)) || r == '\ufe0f' && keycapBase(at(i-1)) && at(i+1) == '\u20e3'
	case r == '\u200d':
		return emoji(i-1) && unicode.Is(unicode.So, at(i+1))
	case tagSpec(r) || r == tagCancel:
		return inTagSequence(rs, i)
	}
	return false
}

// emojiModifier reports a skin-tone modifier, U+1F3FB to U+1F3FF.
func emojiModifier(r rune) bool { return r >= 0x1f3fb && r <= 0x1f3ff }

const (
	blackFlag = '\U0001f3f4'
	tagCancel = '\U000e007f'
)

// tagSpec reports a tag character that may spell a subdivision code: a
// tag digit or lowercase tag letter. Other tag characters (capitals,
// spaces, punctuation) could spell hidden text and are refused.
func tagSpec(r rune) bool { return tagLetter(r) || r >= 0xe0030 && r <= 0xe0039 }

// tagLetter reports a lowercase tag letter, U+E0061 to U+E007A.
func tagLetter(r rune) bool { return r >= 0xe0061 && r <= 0xe007a }

// A subdivision code (Unicode CLDR, UTS #35) is a two-letter region and a
// suffix of one to four letters or digits: "gbeng", "gbsct", "usca". So a
// flag holds three to six tag characters, the first two of them letters.
const (
	minFlagTags = 3
	maxFlagTags = 6
)

// inTagSequence reports whether rs[i], a tag character, belongs to a
// well-formed subdivision flag: the black flag, tag characters spelling a
// subdivision code (two tag letters, then one to four tag letters or
// digits), and the cancel tag that ends it.
func inTagSequence(rs []rune, i int) bool {
	start := i
	if rs[i] == tagCancel {
		start--
	}
	for start >= 0 && tagSpec(rs[start]) {
		start--
	}
	end := i
	for end < len(rs) && tagSpec(rs[end]) {
		end++
	}
	// start is now the rune before the tags and end the rune after them
	// (for the cancel tag, end stays on it).
	tags := end - start - 1
	return tags >= minFlagTags && tags <= maxFlagTags && start >= 0 && rs[start] == blackFlag &&
		end < len(rs) && rs[end] == tagCancel && tagLetter(rs[start+1]) && tagLetter(rs[start+2])
}

// ignorable reports a default-ignorable code point that is not a format
// character (Cf is checked on its own): the Hangul fillers, the combining
// grapheme joiner, variation selectors and the like. They draw nothing.
func ignorable(r rune) bool {
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// scriptSets are the scripts one name may combine: the Unicode "highly
// restrictive" profile (UTS #39), so Japanese, Chinese and Korean names
// that mix their own scripts with Latin are allowed and Latin with Cyrillic
// or Greek is not.
var scriptSets = []map[string]bool{
	{"Latin": true, "Han": true, "Hiragana": true, "Katakana": true},
	{"Latin": true, "Han": true, "Bopomofo": true},
	{"Latin": true, "Han": true, "Hangul": true},
}

// mixedScripts reports whether name's letters come from scripts that no
// scriptSets entry allows together. Digits, punctuation and combining marks
// (Common and Inherited) belong to every script.
func mixedScripts(name string) bool {
	seen := map[string]bool{}
	for _, r := range name {
		if sc := scriptOf(r); sc != "" {
			seen[sc] = true
		}
	}
	if len(seen) <= 1 {
		return false
	}
	for _, set := range scriptSets {
		ok := true
		for sc := range seen {
			if !set[sc] {
				ok = false
				break
			}
		}
		if ok {
			return false
		}
	}
	return true
}

func scriptOf(r rune) string {
	if r < 0x80 {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return "Latin"
		}
		return ""
	}
	for name, table := range unicode.Scripts {
		if name == "Common" || name == "Inherited" {
			continue
		}
		if unicode.Is(table, r) {
			return name
		}
	}
	return ""
}

// nameKey is the form two user names are compared in: NFKC with Unicode
// case folding and default-ignorable code points removed (NFKC_Casefold),
// so full-width letters, ligatures, a no-break space and an invisible
// filler fold to the plain name. Letters from different scripts that look
// alike (Cyrillic "о" and Latin "o") still differ; a new name cannot mix
// scripts, but two names each in one script can look the same.
func nameKey(name string) string {
	s := norm.NFKC.String(name)
	s = cases.Fold().String(s)
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || ignorable(r) {
			return -1
		}
		return r
	}, s)
	return norm.NFKC.String(s)
}

// nameFree reports ErrUserExists when an account other than self has name,
// comparing trimmed nameKey forms. Accounts made before names were cleaned
// may be stored untrimmed or in another form, so this reads the list rather
// than the database's ASCII-only NOCASE match; there are few users.
func (m *Manager) nameFree(ctx context.Context, name string, self int64) error {
	users, err := m.store.ListUsers(ctx)
	if err != nil {
		return err
	}
	key := nameKey(name)
	for _, u := range users {
		if u.ID != self && nameKey(strings.TrimSpace(u.Username)) == key {
			return ErrUserExists
		}
	}
	return nil
}

// signInCandidates finds the accounts a typed sign-in name may mean. A name
// typed exactly as stored wins, so every account that signed in before
// still does. Otherwise every account whose nameKey matches is a candidate:
// "CAFÉ", or "café" with a combining accent, finds "café". Two accounts can
// share a key only if they were made before 2.1, or before 2.1.1 for the
// forms nameKey folds since then. Spaces are not trimmed: an account stored
// with them signs in as before.
//
// work is how many password checks every sign-in makes: the most accounts
// any one key has. SignIn pads to it, so the time a sign-in takes does not
// tell how many accounts a name matches, or whether it matches any.
func (m *Manager) signInCandidates(ctx context.Context, name string) (cands []User, work int, err error) {
	users, err := m.store.ListUsers(ctx)
	if err != nil {
		return nil, 0, err
	}
	key := nameKey(name)
	perKey := map[string]int{}
	var exact *User
	for i, u := range users {
		k := nameKey(u.Username)
		perKey[k]++
		work = max(work, perKey[k])
		if u.Username == name {
			exact = &users[i]
		}
		if k == key {
			cands = append(cands, u)
		}
	}
	if exact != nil {
		cands = []User{*exact}
	}
	return cands, max(work, 1), nil
}

func (m *Manager) ListUsers(ctx context.Context) ([]User, error) { return m.store.ListUsers(ctx) }

// UpdateUser changes username/role and, if newPassword is non-empty, the password.
// It refuses to demote or remove the last admin.
func (m *Manager) UpdateUser(ctx context.Context, actor string, id int64, username string, role Role, newPassword string) error {
	u, ok, err := m.store.UserByID(ctx, id)
	if err != nil || !ok {
		return ErrUserNotFound
	}
	if u.Role == RoleAdmin && role != RoleAdmin {
		if err := m.guardLastAdmin(ctx); err != nil {
			return err
		}
	}
	if !ValidRole(role) {
		return fmt.Errorf("invalid role %q", role)
	}
	// A new name is cleaned (CleanUsername) and must be free. The name the
	// account already has is kept exactly, spaces and all: an account made
	// before names were cleaned signs in with the name it has, and a role
	// change or password reset must not rename it.
	if username != u.Username {
		if username, err = CleanUsername(username); err != nil {
			return err
		}
		if err := m.nameFree(ctx, username, u.ID); err != nil {
			return err
		}
	}
	u.Username, u.Role, u.UpdatedAt = username, role, m.now().UTC()
	if newPassword != "" {
		if len(newPassword) < 8 {
			return errors.New("password must be at least 8 characters")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		u.PasswordHash = string(hash)
	}
	if err := m.store.UpdateUser(ctx, u); err != nil {
		return err
	}
	// Log the user out everywhere: a role change (or password reset) must take
	// effect now, not whenever their current session happens to expire.
	_ = m.store.DeleteSessionsForUser(ctx, u.ID, "")
	_ = m.store.Audit(ctx, actor, "user.update", username)
	return nil
}

func (m *Manager) DeleteUser(ctx context.Context, actor string, id int64) error {
	u, ok, err := m.store.UserByID(ctx, id)
	if err != nil || !ok {
		return ErrUserNotFound
	}
	if u.Role == RoleAdmin {
		if err := m.guardLastAdmin(ctx); err != nil {
			return err
		}
	}
	if err := m.store.DeleteUser(ctx, id); err != nil {
		return err
	}
	_ = m.store.DeleteSessionsForUser(ctx, u.ID, "")
	_ = m.store.Audit(ctx, actor, "user.delete", u.Username)
	return nil
}

// ChangePassword updates the calling user's own password and signs that
// account out of every other session, so a password changed because it
// leaked locks out whoever had it. keep is the caller's own session token.
func (m *Manager) ChangePassword(ctx context.Context, username, keep, current, next string) error {
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil || !ok {
		return ErrUserNotFound
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(current)) != nil {
		return ErrInvalidCredentials
	}
	if len(next) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(next), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	u.PasswordHash, u.UpdatedAt = string(hash), m.now().UTC()
	if err := m.store.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := m.store.DeleteSessionsForUser(ctx, u.ID, sessionKey(keep)); err != nil {
		return err
	}
	_ = m.store.Audit(ctx, username, "user.password", "self")
	return nil
}

// Audit records an action in the audit trail.
func (m *Manager) Audit(ctx context.Context, username, action, detail string) error {
	return m.store.Audit(ctx, username, action, detail)
}

// CreateAPIToken generates a new token, stores its hash, and returns the
// plaintext ONCE (never recoverable afterward). Format: "tsk_" + 32 random bytes.
//
// expires, when not nil, is the moment the token stops working.
func (m *Manager) CreateAPIToken(ctx context.Context, name string, role Role, createdBy string, expires *time.Time) (plaintext string, t APIToken, err error) {
	if !ValidRole(role) {
		return "", APIToken{}, fmt.Errorf("invalid role")
	}
	if expires != nil && !expires.After(m.now()) {
		return "", APIToken{}, errors.New("a token's expiry must be in the future")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", APIToken{}, err
	}
	plaintext = "tsk_" + hex.EncodeToString(buf)
	t = APIToken{Name: name, Role: role, Hash: hashToken(plaintext), CreatedAt: m.now().UTC(), CreatedBy: createdBy}
	if expires != nil {
		e := expires.UTC()
		t.ExpiresAt = &e
	}
	id, err := m.store.CreateAPIToken(ctx, t)
	if err != nil {
		return "", APIToken{}, err
	}
	t.ID = id
	_ = m.store.Audit(ctx, createdBy, "token.create", name+" ("+string(role)+")")
	return plaintext, t, nil
}

// ListAPITokens returns the tokens (metadata only, no hashes/plaintext).
func (m *Manager) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	return m.store.ListAPITokens(ctx)
}

// DeleteAPIToken revokes a token.
func (m *Manager) DeleteAPIToken(ctx context.Context, actor string, id int64) error {
	if err := m.store.DeleteAPIToken(ctx, id); err != nil {
		return err
	}
	_ = m.store.Audit(ctx, actor, "token.delete", fmt.Sprintf("id=%d", id))
	return nil
}

// VerifyAPIToken resolves a presented token to its name + role, or ok=false. It
// updates last-used at most once a minute to avoid a write per request.
func (m *Manager) VerifyAPIToken(ctx context.Context, presented string) (name string, role Role, ok bool) {
	if !strings.HasPrefix(presented, "tsk_") {
		return "", "", false
	}
	t, found, err := m.store.LookupAPIToken(ctx, hashToken(presented))
	if err != nil || !found {
		return "", "", false
	}
	// An expired token is refused like an unknown one. It stays listed so
	// the administrator can see it ended and revoke it.
	if t.ExpiresAt != nil && !m.now().Before(*t.ExpiresAt) {
		return "", "", false
	}
	if m.now().Sub(t.LastUsedAt) > time.Minute {
		_ = m.store.TouchAPIToken(ctx, t.ID, m.now().UTC())
	}
	return t.Name, t.Role, true
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// ListAudit returns the most recent audit entries (newest first).
func (m *Manager) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	return m.store.ListAudit(ctx, limit)
}

func (m *Manager) guardLastAdmin(ctx context.Context) error {
	n, err := m.store.CountAdmins(ctx)
	if err != nil {
		return err
	}
	if n <= 1 {
		return ErrLastAdmin
	}
	return nil
}

// sessionKey is what the store keeps for a session token: its SHA-256. The
// lookup is an indexed equality on the hash, so no comparison ever runs
// against the token itself. An empty token maps to "", which matches no
// session.
func sessionKey(token string) string {
	if token == "" {
		return ""
	}
	return hashToken(token)
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
