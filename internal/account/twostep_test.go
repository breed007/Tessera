package account_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// clock is a test clock that moves in whole TOTP steps.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }
func (c *clock) step()          { c.t = c.t.Add(30 * time.Second) }
func (c *clock) code(sec string) string {
	s, _ := account.TOTPCode(sec, c.t)
	return s
}

type rig struct {
	m    *account.Manager
	st   *sqlite.Store
	clk  *clock
	path string
	key  string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	path := filepath.Join(t.TempDir(), "acct.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := secret.GenerateKey()
	c, _ := secret.New(key)
	clk := &clock{t: time.Now()}
	m := account.NewManager(st)
	m.SetCipher(c)
	m.SetClock(clk.now)
	return &rig{m: m, st: st, clk: clk, path: path, key: key}
}

func (r *rig) user(t *testing.T, name string, role account.Role) {
	t.Helper()
	if err := r.m.CreateUser(context.Background(), "seed", name, "synthetic-pass-1", role); err != nil {
		t.Fatal(err)
	}
}

// enrollAdmin takes an administrator through the first sign-in and returns
// the secret, the session token and the recovery codes.
func (r *rig) enrollAdmin(t *testing.T, name string) (string, string, []string) {
	t.Helper()
	ctx := context.Background()
	res, err := r.m.SignIn(ctx, name, "synthetic-pass-1")
	if err != nil || res.Next != account.StepEnroll || res.Token != "" {
		t.Fatalf("first sign-in: %+v %v, want the enroll step and no session", res, err)
	}
	e, err := r.m.StartEnroll(ctx, res.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	done, err := r.m.ConfirmEnroll(ctx, res.Challenge, r.clk.code(e.Secret))
	if err != nil {
		t.Fatal(err)
	}
	return e.Secret, done.Token, done.RecoveryCodes
}

func (r *rig) sessions(t *testing.T) int {
	t.Helper()
	db, err := sql.Open("sqlite", r.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(1) FROM sessions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An administrator without two-step sign-in gets no session from the
// password: Login refuses, SignIn moves on to enrollment, and nothing is
// stored until the first code is confirmed.
func TestAdminMustEnrollBeforeAnySession(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	if _, _, err := r.m.Login(ctx, "ada", "synthetic-pass-1"); !errors.Is(err, account.ErrSecondStep) {
		t.Fatalf("Login for an administrator without two-step → %v, want ErrSecondStep", err)
	}
	res, err := r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	if err != nil || res.Next != account.StepEnroll {
		t.Fatalf("SignIn → %+v %v", res, err)
	}
	if n := r.sessions(t); n != 0 {
		t.Fatalf("%d sessions after the password step, want none", n)
	}
	// The challenge is not a session.
	if _, _, ok := r.m.Session(ctx, res.Challenge); ok {
		t.Fatal("the challenge token works as a session")
	}
	// The code step is not open to an enrollment challenge.
	if _, err := r.m.SubmitCode(ctx, res.Challenge, "000000"); !errors.Is(err, account.ErrChallenge) {
		t.Errorf("code step on an enroll challenge → %v", err)
	}
	// Confirming before starting has nothing to confirm.
	if _, err := r.m.ConfirmEnroll(ctx, res.Challenge, "000000"); !errors.Is(err, account.ErrNotEnrolling) {
		t.Errorf("confirm before start → %v", err)
	}
	e1, _ := r.m.StartEnroll(ctx, res.Challenge)
	e2, _ := r.m.StartEnroll(ctx, res.Challenge)
	if e1.Secret == "" || e1.Secret != e2.Secret {
		t.Errorf("asking twice gave %q and %q; want the same secret", e1.Secret, e2.Secret)
	}
	if !strings.Contains(e1.URI, "otpauth://totp/Tessera:ada") {
		t.Errorf("URI %s", e1.URI)
	}
	if _, err := r.m.ConfirmEnroll(ctx, res.Challenge, "000000"); !errors.Is(err, account.ErrBadCode) {
		t.Errorf("wrong confirming code → %v", err)
	}
	if n := r.sessions(t); n != 0 {
		t.Fatalf("%d sessions after a wrong code, want none", n)
	}
	done, err := r.m.ConfirmEnroll(ctx, res.Challenge, r.clk.code(e1.Secret))
	if err != nil || done.Token == "" || len(done.RecoveryCodes) != 10 {
		t.Fatalf("confirm → %+v %v", done, err)
	}
	if _, role, ok := r.m.Session(ctx, done.Token); !ok || role != account.RoleAdmin {
		t.Error("the session from enrollment does not work")
	}
	// The challenge is spent.
	if _, err := r.m.ConfirmEnroll(ctx, res.Challenge, r.clk.code(e1.Secret)); !errors.Is(err, account.ErrChallenge) {
		t.Errorf("a used challenge → %v", err)
	}
}

// The code that confirmed enrollment cannot sign in, and each later code
// works once.
func TestCodeStepAndReplay(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	sec, _, _ := r.enrollAdmin(t, "ada")

	res, _ := r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	if res.Next != account.StepCode || res.RecoveryOnly {
		t.Fatalf("second sign-in: %+v", res)
	}
	if _, err := r.m.SubmitCode(ctx, res.Challenge, r.clk.code(sec)); !errors.Is(err, account.ErrBadCode) {
		t.Fatalf("the confirming code reused → %v, want refused", err)
	}
	r.clk.step()
	code := r.clk.code(sec)
	ok, err := r.m.SubmitCode(ctx, res.Challenge, code)
	if err != nil || ok.Token == "" {
		t.Fatalf("fresh code → %+v %v", ok, err)
	}
	again, _ := r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	if _, err := r.m.SubmitCode(ctx, again.Challenge, code); !errors.Is(err, account.ErrBadCode) {
		t.Errorf("the same code in a new sign-in → %v, want refused", err)
	}
}

// A challenge allows five attempts and lives five minutes.
func TestChallengeLimits(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	sec, _, _ := r.enrollAdmin(t, "ada")

	res, _ := r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	for i := range 5 {
		if _, err := r.m.SubmitCode(ctx, res.Challenge, "000000"); !errors.Is(err, account.ErrBadCode) && !errors.Is(err, account.ErrChallenge) {
			t.Fatalf("attempt %d → %v", i+1, err)
		}
	}
	r.clk.step()
	if _, err := r.m.SubmitCode(ctx, res.Challenge, r.clk.code(sec)); !errors.Is(err, account.ErrChallenge) {
		t.Errorf("right code after five wrong ones → %v, want the challenge used up", err)
	}

	res, _ = r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	r.clk.t = r.clk.t.Add(5*time.Minute + time.Second)
	if _, err := r.m.SubmitCode(ctx, res.Challenge, r.clk.code(sec)); !errors.Is(err, account.ErrChallenge) {
		t.Errorf("right code after five minutes → %v, want expired", err)
	}
}

// Recovery codes work once each and say how many are left.
func TestRecoveryCodeSingleUse(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	_, _, codes := r.enrollAdmin(t, "ada")

	res, _ := r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	done, err := r.m.SubmitCode(ctx, res.Challenge, strings.ToUpper(codes[3]))
	if err != nil || done.Token == "" || done.RecoveryLeft != 9 {
		t.Fatalf("recovery code → %+v %v, want a session and 9 left", done, err)
	}
	res, _ = r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	if _, err := r.m.SubmitCode(ctx, res.Challenge, codes[3]); !errors.Is(err, account.ErrBadCode) {
		t.Errorf("the same recovery code twice → %v", err)
	}
	if st, _ := r.m.TwoStep(ctx, "ada"); !st.Enabled || !st.Required || st.RecoveryLeft != 9 {
		t.Errorf("status %+v", st)
	}
}

// The key is sealed at rest: the stored value is not the secret and opens
// only with this server's key.
func TestSecretEncryptedAtRest(t *testing.T) {
	r := newRig(t)
	r.user(t, "ada", account.RoleAdmin)
	sec, _, codes := r.enrollAdmin(t, "ada")
	db, _ := sql.Open("sqlite", r.path)
	defer db.Close()
	var stored string
	if err := db.QueryRow(`SELECT totp_secret FROM users WHERE username = 'ada'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "" || strings.Contains(stored, sec) {
		t.Fatalf("stored secret %q holds the plain key", stored)
	}
	c, _ := secret.New(r.key)
	if plain, err := c.Open(stored); err != nil || plain != sec {
		t.Errorf("stored secret does not open to the key: %v", err)
	}
	var hashes []string
	rows, _ := db.Query(`SELECT code_hash FROM recovery_codes`)
	for rows.Next() {
		var h string
		_ = rows.Scan(&h)
		hashes = append(hashes, h)
	}
	rows.Close()
	all := strings.Join(hashes, " ")
	for _, code := range codes {
		if strings.Contains(all, code) || strings.Contains(all, strings.ReplaceAll(code, "-", "")) {
			t.Errorf("recovery code %s is stored as it is", code)
		}
	}
}

// After a restore onto a server with another secret.key, the authenticator
// cannot be checked. The account is neither let through nor silently locked
// out: only a recovery code passes, and then it must enroll again.
func TestUnreadableSecretNeedsRecoveryThenEnroll(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	sec, _, codes := r.enrollAdmin(t, "ada")

	other, _ := secret.New(secret.GenerateKey())
	r.m.SetCipher(other)
	if got := r.m.UnreadableTwoStep(ctx); got != 1 {
		t.Errorf("UnreadableTwoStep = %d, want 1", got)
	}
	res, err := r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	if err != nil || res.Next != account.StepCode || !res.RecoveryOnly {
		t.Fatalf("sign-in with an unreadable key → %+v %v, want the code step, recovery only", res, err)
	}
	r.clk.step()
	if _, err := r.m.SubmitCode(ctx, res.Challenge, r.clk.code(sec)); !errors.Is(err, account.ErrRecoveryOnly) {
		t.Errorf("authenticator code with an unreadable key → %v", err)
	}
	next, err := r.m.SubmitCode(ctx, res.Challenge, codes[0])
	if err != nil || next.Token != "" || next.Next != account.StepEnroll {
		t.Fatalf("recovery code → %+v %v, want the enroll step and no session", next, err)
	}
	e, err := r.m.StartEnroll(ctx, next.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	done, err := r.m.ConfirmEnroll(ctx, next.Challenge, r.clk.code(e.Secret))
	if err != nil || done.Token == "" {
		t.Fatalf("enroll again → %+v %v", done, err)
	}
	if st, _ := r.m.TwoStep(ctx, "ada"); st.Unreadable || st.RecoveryLeft != 10 {
		t.Errorf("after enrolling again: %+v", st)
	}

	// With no recovery code left, the sign-in says so instead of passing.
	r.m.SetCipher(func() *secret.Cipher { c, _ := secret.New(secret.GenerateKey()); return c }())
	db, _ := sql.Open("sqlite", r.path)
	_, _ = db.Exec(`UPDATE recovery_codes SET used_at = 'x'`)
	db.Close()
	if _, err := r.m.SignIn(ctx, "ada", "synthetic-pass-1"); !errors.Is(err, account.ErrTwoStepUnreadable) {
		t.Errorf("unreadable key and no codes → %v, want ErrTwoStepUnreadable", err)
	}
}

// An administrator session is refused while the account has no two-step
// sign-in, whatever left it there.
func TestAdminSessionWithoutTwoStepIsRefused(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	r.user(t, "otto", account.RoleOperator)
	_, tok, _ := r.enrollAdmin(t, "ada")
	u, _, _ := r.st.UserByName(ctx, "ada")
	// Behind the manager's back: the row loses its key, the session stays.
	if err := r.st.DisableTOTP(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := r.m.Session(ctx, tok); ok {
		t.Error("an administrator session without two-step sign-in was accepted")
	}

	// Promoting an operator ends its sessions; the next sign-in enrolls.
	otok, _, err := r.m.Login(ctx, "otto", "synthetic-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	ou, _, _ := r.st.UserByName(ctx, "otto")
	if err := r.m.UpdateUser(ctx, "seed", ou.ID, "otto", account.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := r.m.Session(ctx, otok); ok {
		t.Error("a promoted operator kept a session without two-step sign-in")
	}
	if res, _ := r.m.SignIn(ctx, "otto", "synthetic-pass-1"); res.Next != account.StepEnroll {
		t.Errorf("promoted operator's sign-in → %+v, want enroll", res)
	}
}

// Resetting another account ends its sessions and any sign-in in progress.
func TestResetTwoStep(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	_, tok, _ := r.enrollAdmin(t, "ada")
	pending, _ := r.m.SignIn(ctx, "ada", "synthetic-pass-1")

	u, err := r.m.ResetTwoStepByName(ctx, "cli", "ada")
	if err != nil || u.Username != "ada" {
		t.Fatalf("reset → %v", err)
	}
	if _, _, ok := r.m.Session(ctx, tok); ok {
		t.Error("a session survived the reset")
	}
	if _, err := r.m.SubmitCode(ctx, pending.Challenge, "000000"); !errors.Is(err, account.ErrChallenge) {
		t.Errorf("a sign-in in progress survived the reset: %v", err)
	}
	if res, _ := r.m.SignIn(ctx, "ada", "synthetic-pass-1"); res.Next != account.StepEnroll {
		t.Errorf("after the reset: %+v, want enroll", res)
	}
	if _, err := r.m.ResetTwoStepByName(ctx, "cli", "nobody"); !errors.Is(err, account.ErrUserNotFound) {
		t.Errorf("reset of a missing account → %v", err)
	}
	entries, _ := r.m.ListAudit(ctx, 5)
	if len(entries) == 0 || entries[0].Action != "user.two_step.reset" || entries[0].Username != "cli" {
		t.Errorf("audit %+v", entries)
	}
}

// Operators and viewers choose. Turning it on needs the password and the
// first code and signs out other sessions; off needs a code, not the password;
// new recovery codes need a code. Administrators cannot turn it off.
func TestSelfServiceTwoStep(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "otto", account.RoleOperator)
	keep, _, _ := r.m.Login(ctx, "otto", "synthetic-pass-1")
	other, _, _ := r.m.Login(ctx, "otto", "synthetic-pass-1")

	if _, err := r.m.BeginSelfEnroll(ctx, "otto", "wrong-pass", ""); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("setup with a wrong password → %v", err)
	}
	if _, err := r.m.BeginSelfEnroll(ctx, "otto", "", "123456"); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("setup with a code but no two-step yet → %v", err)
	}
	if _, err := r.m.ConfirmSelfEnroll(ctx, "otto", keep, "123456"); !errors.Is(err, account.ErrNotEnrolling) {
		t.Fatalf("confirm without setup → %v", err)
	}
	e, err := r.m.BeginSelfEnroll(ctx, "otto", "synthetic-pass-1", "")
	if err != nil {
		t.Fatal(err)
	}
	codes, err := r.m.ConfirmSelfEnroll(ctx, "otto", keep, r.clk.code(e.Secret))
	if err != nil || len(codes) != 10 {
		t.Fatalf("confirm → %v %v", codes, err)
	}
	if _, _, ok := r.m.Session(ctx, keep); !ok {
		t.Error("turning it on signed out the session that did it")
	}
	if _, _, ok := r.m.Session(ctx, other); ok {
		t.Error("turning it on left another session signed in")
	}
	if res, _ := r.m.SignIn(ctx, "otto", "synthetic-pass-1"); res.Next != account.StepCode {
		t.Errorf("sign-in after turning it on → %+v", res)
	}

	// New recovery codes need a current authenticator code.
	if _, err := r.m.RegenerateRecoveryCodes(ctx, "otto", codes[0]); !errors.Is(err, account.ErrBadCode) {
		t.Errorf("new codes with a recovery code → %v", err)
	}
	r.clk.step()
	fresh, err := r.m.RegenerateRecoveryCodes(ctx, "otto", r.clk.code(e.Secret))
	if err != nil || len(fresh) != 10 {
		t.Fatalf("new codes → %v", err)
	}
	res, _ := r.m.SignIn(ctx, "otto", "synthetic-pass-1")
	if _, err := r.m.SubmitCode(ctx, res.Challenge, codes[1]); !errors.Is(err, account.ErrBadCode) {
		t.Errorf("an old recovery code after new ones → %v", err)
	}

	// Off, with a code; another session ends, this one stays.
	other, _ = func() (string, error) {
		res, _ := r.m.SignIn(ctx, "otto", "synthetic-pass-1")
		d, err := r.m.SubmitCode(ctx, res.Challenge, fresh[0])
		return d.Token, err
	}()
	if err := r.m.DisableTwoStep(ctx, "otto", keep, "", "999999"); !errors.Is(err, account.ErrBadCode) {
		t.Errorf("off with a wrong code → %v", err)
	}
	// While it is on, the password alone changes nothing: a stolen password
	// and an open session cannot strip the second step.
	if err := r.m.DisableTwoStep(ctx, "otto", keep, "synthetic-pass-1", ""); !errors.Is(err, account.ErrBadCode) {
		t.Errorf("off with the password alone → %v", err)
	}
	if _, err := r.m.BeginSelfEnroll(ctx, "otto", "synthetic-pass-1", ""); !errors.Is(err, account.ErrBadCode) {
		t.Errorf("new app with the password alone → %v", err)
	}
	r.clk.step()
	if err := r.m.DisableTwoStep(ctx, "otto", keep, "", r.clk.code(e.Secret)); err != nil {
		t.Fatalf("off → %v", err)
	}
	if _, _, ok := r.m.Session(ctx, other); ok {
		t.Error("turning it off left another session signed in")
	}
	if tok, _, err := r.m.Login(ctx, "otto", "synthetic-pass-1"); err != nil || tok == "" {
		t.Errorf("password-only sign-in after turning it off → %v", err)
	}

	r.user(t, "ada", account.RoleAdmin)
	_, atok, adaCodes := r.enrollAdmin(t, "ada")
	if err := r.m.DisableTwoStep(ctx, "ada", atok, "synthetic-pass-1", ""); !errors.Is(err, account.ErrTwoStepRequired) {
		t.Errorf("administrator turning it off → %v", err)
	}
	// An administrator can replace the app, given a recovery code (the
	// lost-phone path) or a current code.
	e2, err := r.m.BeginSelfEnroll(ctx, "ada", "", adaCodes[0])
	if err != nil {
		t.Fatalf("new app with a recovery code → %v", err)
	}
	if st, _ := r.m.TwoStep(ctx, "ada"); st.RecoveryLeft != 9 {
		t.Errorf("the recovery code was not used up: %+v", st)
	}
	r.clk.step()
	if _, err := r.m.ConfirmSelfEnroll(ctx, "ada", atok, r.clk.code(e2.Secret)); err != nil {
		t.Errorf("administrator replacing the app → %v", err)
	}
}

// Without a master key there is nothing to seal the secret with, so
// enrollment is refused rather than storing it in the clear.
func TestEnrollNeedsSecretKey(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	r.m.SetCipher(&secret.Cipher{})
	res, _ := r.m.SignIn(ctx, "ada", "synthetic-pass-1")
	if _, err := r.m.StartEnroll(ctx, res.Challenge); !errors.Is(err, account.ErrNoSecrets) {
		t.Errorf("enroll without a key → %v", err)
	}
}

// A session that did not pass the code step is refused for an account that
// has two-step sign-in on, and for any administrator, even when it exists:
// one made by 2.0 against a 2.1 database after a downgrade and re-upgrade,
// say. A password-only session of an account without it keeps working.
func TestUnmarkedSessionIsRefused(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.user(t, "ada", account.RoleAdmin)
	r.user(t, "otto", account.RoleOperator)
	r.user(t, "vic", account.RoleViewer)
	_, adaTok, _ := r.enrollAdmin(t, "ada")
	if _, _, ok := r.m.Session(ctx, adaTok); !ok {
		t.Fatal("a session that passed the code step was refused")
	}
	keep, _, _ := r.m.Login(ctx, "otto", "synthetic-pass-1")
	e, _ := r.m.BeginSelfEnroll(ctx, "otto", "synthetic-pass-1", "")
	if _, err := r.m.ConfirmSelfEnroll(ctx, "otto", keep, r.clk.code(e.Secret)); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := r.m.Session(ctx, keep); !ok {
		t.Error("the session that turned two-step on was refused afterward")
	}
	exp := time.Now().Add(time.Hour)
	// What 2.0 writes against this database: a session with no two_step
	// mark, for a token whose hash is the row key.
	for name, want := range map[string]bool{"ada": false, "otto": false, "vic": true} {
		u, _, _ := r.st.UserByName(ctx, name)
		tok := "unmarked-" + name
		if err := r.st.CreateSession(ctx, sha(tok), u.ID, u.Username, u.Role, exp, false); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := r.m.Session(ctx, tok); ok != want {
			t.Errorf("%s's password-only session accepted=%v, want %v", name, ok, want)
		}
	}
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
