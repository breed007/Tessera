package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/breed007/Tessera/internal/secret"
)

// Two-step sign-in (2.1.0): after the password, a six-digit code from an
// authenticator app (RFC 6238 TOTP) or a single-use recovery code.
//
// Required for administrators, optional for operators and viewers. API
// tokens are unaffected. The rules this file enforces:
//
//   - No session exists until both steps pass. Between them the browser holds
//     a short-lived challenge (5 minutes, 5 attempts); it opens nothing but
//     the second step.
//   - An administrator without two-step sign-in sets it up as the second
//     step, before any session is created, and Session refuses an
//     administrator session that somehow lacks it.
//   - The secret is sealed with the master key (secret.key) and never leaves
//     the server after enrollment. Recovery codes are stored as hashes.
//   - A code's time step is accepted once per account (replay guard).
//   - A secret that cannot be opened (restored onto a server with another
//     secret.key) is never skipped: the account must use a recovery code and
//     then enroll again, or have an administrator reset it.

// Step names what a sign-in still needs.
type Step string

const (
	StepCode   Step = "code"   // a code from the authenticator app, or a recovery code
	StepEnroll Step = "enroll" // set up an authenticator app (required for administrators)
)

const (
	challengeTTL      = 5 * time.Minute
	challengeAttempts = 5
	maxChallenges     = 4096
	enrollTTL         = 10 * time.Minute
	recoveryCodeCount = 10
)

var (
	// ErrSecondStep means the password was right and the sign-in needs a
	// second step; Login returns it in place of a session.
	ErrSecondStep = errors.New("two-step sign-in required")
	// ErrChallenge means the pending sign-in is unknown, expired or used up:
	// start again with the password.
	ErrChallenge = errors.New("this sign-in has expired; start again with your password")
	// ErrBadCode is a code that does not match, or one already used.
	ErrBadCode = errors.New("that code is not right")
	// ErrRecoveryOnly means the server cannot read this account's
	// authenticator key, so only a recovery code is accepted.
	ErrRecoveryOnly = errors.New("this server cannot check authenticator codes for this account; use a recovery code")
	// ErrTwoStepUnreadable means the key cannot be read and no recovery code
	// is left: an administrator has to reset two-step sign-in.
	ErrTwoStepUnreadable = errors.New("this server cannot read your two-step sign-in setup and no recovery codes are left; ask an administrator to reset it")
	// ErrTwoStepRequired refuses turning two-step sign-in off for an
	// administrator.
	ErrTwoStepRequired = errors.New("two-step sign-in is required for administrators")
	// ErrNoSecrets means there is no master key to seal the secret with.
	ErrNoSecrets = errors.New("two-step sign-in needs the server's secret key (secret.key)")
	// ErrNotEnrolling means there is no setup in progress to confirm.
	ErrNotEnrolling = errors.New("no setup in progress; start again")
)

// SignInResult is the outcome of a sign-in step.
type SignInResult struct {
	// Token is the session token once sign-in is complete; empty otherwise.
	Token string
	User  User
	// Next is the step still needed, with Challenge the token that carries
	// the sign-in to it. Empty when Token is set.
	Next      Step
	Challenge string
	// RecoveryOnly is set on a code step when only a recovery code can pass.
	RecoveryOnly bool
	// RecoveryLeft is how many recovery codes remain after one was used, or
	// -1 when none was used.
	RecoveryLeft int
	// RecoveryCodes are the new codes, shown once, after enrollment.
	RecoveryCodes []string
}

// Enrollment is a secret waiting for its first code. The secret is shown so
// it can be typed into an app; it is never shown again after confirmation.
type Enrollment struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// TwoStepStatus describes an account's two-step sign-in for display.
type TwoStepStatus struct {
	Enabled      bool `json:"enabled"`
	Required     bool `json:"required"`
	RecoveryLeft int  `json:"recovery_codes_left"`
	// Unreadable is set when the key is stored but this server cannot open
	// it (a backup restored onto a server with another secret.key).
	Unreadable bool `json:"unreadable,omitempty"`
}

// challenge is a sign-in between its two steps, held in memory only: a
// restart ends it, which costs a password retype and nothing else.
type challenge struct {
	userID       int64
	step         Step
	recoveryOnly bool
	pending      string // enrollment secret, plaintext, never stored
	attempts     int
	expires      time.Time
}

type pendingEnroll struct {
	secret  string
	expires time.Time
}

// twoStep is the Manager's in-memory state for two-step sign-in.
type twoStep struct {
	mu         sync.Mutex
	challenges map[string]*challenge    // by hash of the challenge token
	enrolling  map[int64]*pendingEnroll // signed-in users setting up an app
}

// SetCipher gives the manager the master key it seals authenticator keys
// with. Without one, enrollment is refused (ErrNoSecrets).
func (m *Manager) SetCipher(c *secret.Cipher) { m.cipher = c }

// SetClock replaces the manager's clock. Tests use it to step through TOTP
// time steps without waiting 30 seconds for each.
func (m *Manager) SetClock(now func() time.Time) { m.now = now }

// SetHostLabel names this server in authenticator apps ("alice@<host>").
func (m *Manager) SetHostLabel(host string) { m.hostLabel = host }

// needsSecondStep decides what a correct password leads to.
func (m *Manager) needsSecondStep(ctx context.Context, u User) (Step, bool, error) {
	if u.TOTPSecret != "" {
		if _, err := m.openSecret(u); err != nil {
			left, cerr := m.store.RecoveryCodesLeft(ctx, u.ID)
			if cerr != nil {
				return "", false, cerr
			}
			if left == 0 {
				return "", false, ErrTwoStepUnreadable
			}
			return StepCode, true, nil
		}
		return StepCode, false, nil
	}
	if u.Role == RoleAdmin {
		return StepEnroll, false, nil
	}
	return "", false, nil
}

// SignIn checks the password and either opens a session or starts the
// second step. It never opens a session for an account that needs one.
func (m *Manager) SignIn(ctx context.Context, username, password string) (SignInResult, error) {
	cands, work, err := m.signInCandidates(ctx, username)
	if err != nil {
		return SignInResult{}, err
	}
	// The password is checked against every candidate, and the checks are
	// padded with a dummy to the same count for every name, so neither the
	// answer nor its time says that a name matches several accounts until
	// the password is right for more than one of them.
	var right []User
	for _, c := range cands {
		if comparePassword([]byte(c.PasswordHash), []byte(password)) == nil {
			right = append(right, c)
		}
	}
	for range work - len(cands) {
		_ = comparePassword(dummyHash, []byte(password))
	}
	switch {
	case len(right) == 0:
		return SignInResult{}, ErrInvalidCredentials
	case len(right) > 1:
		_ = m.store.Audit(ctx, "", "login.ambiguous_name", username)
		return SignInResult{}, ErrAmbiguousName
	}
	u := right[0]
	step, recoveryOnly, err := m.needsSecondStep(ctx, u)
	if err != nil {
		return SignInResult{}, err
	}
	if step == "" {
		token, err := m.openSession(ctx, u, false)
		if err != nil {
			return SignInResult{}, err
		}
		return SignInResult{Token: token, User: u, RecoveryLeft: -1}, nil
	}
	return SignInResult{
		User: u, Next: step, Challenge: m.newChallenge(u.ID, step, recoveryOnly),
		RecoveryOnly: recoveryOnly, RecoveryLeft: -1,
	}, nil
}

// comparePassword is bcrypt's check; a test counts the calls.
var comparePassword = bcrypt.CompareHashAndPassword

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not-a-real-password"), bcrypt.DefaultCost)

// openSession creates a session; passed records that it came through the
// code step.
func (m *Manager) openSession(ctx context.Context, u User, passed bool) (string, error) {
	token := randomToken()
	if err := m.store.CreateSession(ctx, sessionKey(token), u.ID, u.Username, u.Role, m.now().Add(m.sessionTTL), passed); err != nil {
		return "", err
	}
	return token, nil
}

func (m *Manager) newChallenge(userID int64, step Step, recoveryOnly bool) string {
	token := randomToken()
	now := m.now()
	m.ts.mu.Lock()
	defer m.ts.mu.Unlock()
	if m.ts.challenges == nil {
		m.ts.challenges = map[string]*challenge{}
	}
	if len(m.ts.challenges) >= maxChallenges {
		for k, c := range m.ts.challenges {
			if now.After(c.expires) {
				delete(m.ts.challenges, k)
			}
		}
		// Still full of live sign-ins: drop the oldest, never all of them,
		// so a flood of password steps cannot end everyone's sign-in.
		for len(m.ts.challenges) >= maxChallenges {
			var oldest string
			var at time.Time
			for k, c := range m.ts.challenges {
				if oldest == "" || c.expires.Before(at) {
					oldest, at = k, c.expires
				}
			}
			delete(m.ts.challenges, oldest)
		}
	}
	m.ts.challenges[hashToken(token)] = &challenge{userID: userID, step: step, recoveryOnly: recoveryOnly, expires: now.Add(challengeTTL)}
	return token
}

// takeChallenge returns a live challenge and counts an attempt against it;
// one past its attempts, or past its time, is removed and refused. The
// caller holds no lock afterward; the returned copy is what it acts on.
func (m *Manager) takeChallenge(token string, want Step) (challenge, error) {
	if token == "" {
		return challenge{}, ErrChallenge
	}
	key := hashToken(token)
	m.ts.mu.Lock()
	defer m.ts.mu.Unlock()
	c, ok := m.ts.challenges[key]
	if !ok {
		return challenge{}, ErrChallenge
	}
	if m.now().After(c.expires) || c.attempts >= challengeAttempts {
		delete(m.ts.challenges, key)
		return challenge{}, ErrChallenge
	}
	if c.step != want {
		return challenge{}, ErrChallenge
	}
	c.attempts++
	return *c, nil
}

func (m *Manager) endChallenge(token string) {
	m.ts.mu.Lock()
	defer m.ts.mu.Unlock()
	delete(m.ts.challenges, hashToken(token))
}

// ChallengeUser reports which account a pending sign-in belongs to, without
// counting an attempt, so failures can be throttled per account. ok is false
// for an unknown or expired one.
func (m *Manager) ChallengeUser(token string) (userID int64, ok bool) {
	if token == "" {
		return 0, false
	}
	m.ts.mu.Lock()
	defer m.ts.mu.Unlock()
	c, found := m.ts.challenges[hashToken(token)]
	if !found || m.now().After(c.expires) || c.attempts >= challengeAttempts {
		return 0, false
	}
	return c.userID, true
}

// SubmitCode answers the code step with an authenticator code or a recovery
// code. With a recovery code for an account whose key cannot be read, the
// sign-in moves on to enrollment instead of opening a session.
func (m *Manager) SubmitCode(ctx context.Context, token, code string) (SignInResult, error) {
	c, err := m.takeChallenge(token, StepCode)
	if err != nil {
		return SignInResult{}, err
	}
	u, ok, err := m.store.UserByID(ctx, c.userID)
	if err != nil {
		return SignInResult{}, err
	}
	if !ok || u.TOTPSecret == "" {
		// Deleted, or reset by an administrator since the password step.
		m.endChallenge(token)
		return SignInResult{}, ErrChallenge
	}
	res := SignInResult{User: u, RecoveryLeft: -1}
	if isSixDigits(code) {
		if c.recoveryOnly {
			return SignInResult{}, ErrRecoveryOnly
		}
		if err := m.checkTOTP(ctx, u, code); err != nil {
			return SignInResult{}, err
		}
	} else {
		left, err := m.useRecoveryCode(ctx, u, code)
		if err != nil {
			return SignInResult{}, err
		}
		res.RecoveryLeft = left
		_ = m.store.Audit(ctx, u.Username, "user.two_step.recovery_used", "")
		if c.recoveryOnly {
			m.endChallenge(token)
			res.Next = StepEnroll
			res.Challenge = m.newChallenge(u.ID, StepEnroll, false)
			return res, nil
		}
	}
	m.endChallenge(token)
	if res.Token, err = m.openSession(ctx, u, true); err != nil {
		return SignInResult{}, err
	}
	return res, nil
}

// StartEnroll returns the secret for the enrollment step of a pending
// sign-in. Asking again returns the same secret until it is confirmed, so a
// page reload does not leave a dead entry in the app.
func (m *Manager) StartEnroll(ctx context.Context, token string) (Enrollment, error) {
	if !m.cipher.Enabled() {
		return Enrollment{}, ErrNoSecrets
	}
	key := hashToken(token)
	m.ts.mu.Lock()
	c, ok := m.ts.challenges[key]
	if !ok || token == "" || m.now().After(c.expires) || c.step != StepEnroll {
		m.ts.mu.Unlock()
		return Enrollment{}, ErrChallenge
	}
	if c.pending == "" {
		c.pending = NewTOTPSecret()
		// Setting up an app takes longer than typing a code.
		c.expires = m.now().Add(enrollTTL)
	}
	sec, uid := c.pending, c.userID
	m.ts.mu.Unlock()
	u, found, err := m.store.UserByID(ctx, uid)
	if err != nil {
		return Enrollment{}, err
	}
	if !found {
		m.endChallenge(token)
		return Enrollment{}, ErrChallenge
	}
	return Enrollment{Secret: sec, URI: OTPAuthURI(u.Username, m.hostLabel, sec)}, nil
}

// ConfirmEnroll finishes the enrollment step with the first code from the
// app: two-step sign-in is turned on, recovery codes are made, every other
// session of the account ends, and a session opens.
func (m *Manager) ConfirmEnroll(ctx context.Context, token, code string) (SignInResult, error) {
	c, err := m.takeChallenge(token, StepEnroll)
	if err != nil {
		return SignInResult{}, err
	}
	if c.pending == "" {
		return SignInResult{}, ErrNotEnrolling
	}
	u, ok, err := m.store.UserByID(ctx, c.userID)
	if err != nil {
		return SignInResult{}, err
	}
	if !ok {
		m.endChallenge(token)
		return SignInResult{}, ErrChallenge
	}
	codes, err := m.enable(ctx, u, c.pending, code)
	if err != nil {
		return SignInResult{}, err
	}
	m.endChallenge(token)
	if err := m.store.DeleteSessionsForUser(ctx, u.ID, ""); err != nil {
		return SignInResult{}, err
	}
	token2, err := m.openSession(ctx, u, true)
	if err != nil {
		return SignInResult{}, err
	}
	return SignInResult{Token: token2, User: u, RecoveryLeft: -1, RecoveryCodes: codes}, nil
}

// enable checks the first code against a new secret and stores it sealed,
// with a fresh set of recovery codes. The confirming code's step is recorded
// so the same code cannot then be used to sign in.
func (m *Manager) enable(ctx context.Context, u User, plain, code string) ([]string, error) {
	if !m.cipher.Enabled() {
		return nil, ErrNoSecrets
	}
	step, ok := matchTOTP(plain, code, m.now(), 0)
	if !ok {
		return nil, ErrBadCode
	}
	sealed, err := m.cipher.Seal(plain)
	if err != nil {
		return nil, err
	}
	codes, hashes := newRecoveryCodes()
	if err := m.store.EnableTOTP(ctx, u.ID, sealed, step, hashes); err != nil {
		return nil, err
	}
	_ = m.store.Audit(ctx, u.Username, "user.two_step.on", "")
	return codes, nil
}

func (m *Manager) openSecret(u User) (string, error) {
	if !m.cipher.Enabled() {
		return "", ErrNoSecrets
	}
	plain, err := m.cipher.Open(u.TOTPSecret)
	if err != nil {
		return "", err
	}
	if _, err := decodeTOTPSecret(plain); err != nil {
		return "", err
	}
	return plain, nil
}

// checkTOTP accepts an authenticator code once: it must match a step within
// the skew window that is newer than the last one accepted, and claiming
// that step is atomic.
func (m *Manager) checkTOTP(ctx context.Context, u User, code string) error {
	plain, err := m.openSecret(u)
	if err != nil {
		return ErrRecoveryOnly
	}
	step, ok := matchTOTP(plain, code, m.now(), u.TOTPLastStep)
	if !ok {
		return ErrBadCode
	}
	won, err := m.store.ClaimTOTPStep(ctx, u.ID, step)
	if err != nil {
		return err
	}
	if !won {
		return ErrBadCode
	}
	return nil
}

func (m *Manager) useRecoveryCode(ctx context.Context, u User, code string) (int, error) {
	n := normalizeRecovery(code)
	if len(n) != recoveryCodeLen {
		return 0, ErrBadCode
	}
	used, err := m.store.UseRecoveryCode(ctx, u.ID, hashRecovery(n), m.now().UTC())
	if err != nil {
		return 0, err
	}
	if !used {
		return 0, ErrBadCode
	}
	return m.store.RecoveryCodesLeft(ctx, u.ID)
}

// ── signed-in account settings ───────────────────────────────────────────────

// TwoStep reports an account's two-step sign-in state.
func (m *Manager) TwoStep(ctx context.Context, username string) (TwoStepStatus, error) {
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil || !ok {
		return TwoStepStatus{}, ErrUserNotFound
	}
	return m.status(ctx, u)
}

func (m *Manager) status(ctx context.Context, u User) (TwoStepStatus, error) {
	st := TwoStepStatus{Enabled: u.TOTPSecret != "", Required: u.Role == RoleAdmin}
	if !st.Enabled {
		return st, nil
	}
	if _, err := m.openSecret(u); err != nil {
		st.Unreadable = true
	}
	n, err := m.store.RecoveryCodesLeft(ctx, u.ID)
	st.RecoveryLeft = n
	return st, err
}

// UserTwoStep is the two-step state of every account, for the Users list:
// "on", "off", or "unreadable" when the key is stored but cannot be opened.
func (m *Manager) UserTwoStep(u User) string {
	switch {
	case u.TOTPSecret == "":
		return "off"
	case func() bool { _, err := m.openSecret(u); return err != nil }():
		return "unreadable"
	}
	return "on"
}

// UnreadableTwoStep counts accounts whose stored key this server cannot
// open, for a warning at start.
func (m *Manager) UnreadableTwoStep(ctx context.Context) int {
	users, err := m.store.ListUsers(ctx)
	if err != nil {
		return 0
	}
	n := 0
	for _, u := range users {
		if m.UserTwoStep(u) == "unreadable" {
			n++
		}
	}
	return n
}

// proveIdentity checks who is asking before a change to two-step sign-in.
// While it is off, the current password does. While it is on, only the
// second factor does: a current authenticator code, or a recovery code
// (which it uses up). A stolen password and an open session are then not
// enough to strip the second step or move it to another phone. Someone who
// lost the phone signs in with a recovery code and uses another one here.
func (m *Manager) proveIdentity(ctx context.Context, u User, password, code string) error {
	if u.TOTPSecret == "" {
		if password == "" || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
			return ErrInvalidCredentials
		}
		return nil
	}
	switch {
	case code == "":
		return ErrBadCode
	case isSixDigits(code):
		return m.checkTOTP(ctx, u, code)
	default:
		if _, err := m.useRecoveryCode(ctx, u, code); err != nil {
			return err
		}
		_ = m.store.Audit(ctx, u.Username, "user.two_step.recovery_used", "account settings")
		return nil
	}
}

// BeginSelfEnroll starts setting up (or replacing) the signed-in account's
// authenticator app. It needs the current password while two-step sign-in
// is off, and a current code or a recovery code while it is on (see
// proveIdentity). Nothing changes until ConfirmSelfEnroll.
func (m *Manager) BeginSelfEnroll(ctx context.Context, username, password, code string) (Enrollment, error) {
	if !m.cipher.Enabled() {
		return Enrollment{}, ErrNoSecrets
	}
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil || !ok {
		return Enrollment{}, ErrUserNotFound
	}
	if err := m.proveIdentity(ctx, u, password, code); err != nil {
		return Enrollment{}, err
	}
	sec := NewTOTPSecret()
	m.ts.mu.Lock()
	if m.ts.enrolling == nil {
		m.ts.enrolling = map[int64]*pendingEnroll{}
	}
	m.ts.enrolling[u.ID] = &pendingEnroll{secret: sec, expires: m.now().Add(enrollTTL)}
	m.ts.mu.Unlock()
	return Enrollment{Secret: sec, URI: OTPAuthURI(u.Username, m.hostLabel, sec)}, nil
}

// ConfirmSelfEnroll turns two-step sign-in on with the first code from the
// new app, replaces the recovery codes, and signs the account out of every
// other session. keep is the caller's own session token.
func (m *Manager) ConfirmSelfEnroll(ctx context.Context, username, keep, code string) ([]string, error) {
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil || !ok {
		return nil, ErrUserNotFound
	}
	m.ts.mu.Lock()
	p := m.ts.enrolling[u.ID]
	if p != nil && m.now().After(p.expires) {
		delete(m.ts.enrolling, u.ID)
		p = nil
	}
	m.ts.mu.Unlock()
	if p == nil {
		return nil, ErrNotEnrolling
	}
	codes, err := m.enable(ctx, u, p.secret, code)
	if err != nil {
		return nil, err
	}
	m.ts.mu.Lock()
	delete(m.ts.enrolling, u.ID)
	m.ts.mu.Unlock()
	if err := m.store.DeleteSessionsForUser(ctx, u.ID, sessionKey(keep)); err != nil {
		return nil, err
	}
	// The session that turned it on has just shown a code.
	if err := m.store.MarkSessionTwoStep(ctx, sessionKey(keep)); err != nil {
		return nil, err
	}
	return codes, nil
}

// DisableTwoStep turns two-step sign-in off for the signed-in account, given
// a current code or a recovery code. Administrators cannot: it is
// required for them (they can set up a new app instead). Every other session
// of the account ends.
func (m *Manager) DisableTwoStep(ctx context.Context, username, keep, password, code string) error {
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil || !ok {
		return ErrUserNotFound
	}
	if u.Role == RoleAdmin {
		return ErrTwoStepRequired
	}
	if u.TOTPSecret == "" {
		return nil
	}
	if err := m.proveIdentity(ctx, u, password, code); err != nil {
		return err
	}
	if err := m.store.DisableTOTP(ctx, u.ID); err != nil {
		return err
	}
	if err := m.store.DeleteSessionsForUser(ctx, u.ID, sessionKey(keep)); err != nil {
		return err
	}
	_ = m.store.Audit(ctx, u.Username, "user.two_step.off", "self")
	return nil
}

// RegenerateRecoveryCodes replaces the signed-in account's recovery codes,
// given a current authenticator code. The old codes stop working.
func (m *Manager) RegenerateRecoveryCodes(ctx context.Context, username, code string) ([]string, error) {
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil || !ok {
		return nil, ErrUserNotFound
	}
	if u.TOTPSecret == "" {
		return nil, ErrNotEnrolling
	}
	if err := m.checkTOTP(ctx, u, code); err != nil {
		return nil, err
	}
	codes, hashes := newRecoveryCodes()
	if err := m.store.ReplaceRecoveryCodes(ctx, u.ID, hashes); err != nil {
		return nil, err
	}
	_ = m.store.Audit(ctx, u.Username, "user.two_step.recovery_codes", "self")
	return codes, nil
}

// ResetTwoStep clears another account's two-step sign-in (an administrator
// action, or `tessera user reset-2fa` on the host). The account is signed out
// everywhere; an administrator sets up a new app at the next sign-in, anyone
// else signs in with the password alone until they turn it on again.
func (m *Manager) ResetTwoStep(ctx context.Context, actor string, id int64) (User, error) {
	u, ok, err := m.store.UserByID(ctx, id)
	if err != nil {
		return User{}, err
	}
	if !ok {
		return User{}, ErrUserNotFound
	}
	if err := m.store.DisableTOTP(ctx, u.ID); err != nil {
		return User{}, err
	}
	if err := m.store.DeleteSessionsForUser(ctx, u.ID, ""); err != nil {
		return User{}, err
	}
	m.ts.mu.Lock()
	delete(m.ts.enrolling, u.ID)
	for k, c := range m.ts.challenges {
		if c.userID == u.ID {
			delete(m.ts.challenges, k)
		}
	}
	m.ts.mu.Unlock()
	_ = m.store.Audit(ctx, actor, "user.two_step.reset", u.Username)
	return u, nil
}

// ResetTwoStepByName is ResetTwoStep for the command line, by user name.
func (m *Manager) ResetTwoStepByName(ctx context.Context, actor, username string) (User, error) {
	u, ok, err := m.store.UserByName(ctx, username)
	if err != nil {
		return User{}, err
	}
	if !ok {
		return User{}, ErrUserNotFound
	}
	return m.ResetTwoStep(ctx, actor, u.ID)
}

// ── recovery codes ───────────────────────────────────────────────────────────

// recoveryAlphabet is lowercase Crockford base32: no i, l, o or u, so a code
// read aloud or copied by hand has nothing to confuse.
const (
	recoveryAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	recoveryCodeLen  = 16 // 80 bits, shown as four groups of four
)

func newRecoveryCodes() (codes, hashes []string) {
	for range recoveryCodeCount {
		b := make([]byte, recoveryCodeLen)
		_, _ = rand.Read(b)
		var sb strings.Builder
		for i, v := range b {
			if i > 0 && i%4 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(v)%len(recoveryAlphabet)])
		}
		code := sb.String()
		codes = append(codes, code)
		hashes = append(hashes, hashRecovery(normalizeRecovery(code)))
	}
	return codes, hashes
}

// normalizeRecovery folds what people type into the canonical code: case,
// spaces and dashes do not matter, and the letters Crockford base32 leaves
// out read as the digits they look like.
func normalizeRecovery(code string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(code) {
		switch r {
		case ' ', '-', '\t':
			continue
		case 'o':
			r = '0'
		case 'i', 'l':
			r = '1'
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// hashRecovery is what the store keeps for a recovery code. The codes carry
// 80 random bits, so a plain SHA-256 is out of reach of guessing; it is not
// keyed to secret.key on purpose, so the codes survive a restore onto a
// server with another key.
func hashRecovery(normalized string) string {
	sum := sha256.Sum256([]byte("tessera-recovery-code:" + normalized))
	return hex.EncodeToString(sum[:])
}
