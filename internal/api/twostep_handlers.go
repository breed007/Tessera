package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/breed007/Tessera/internal/account"
)

// Two-step sign-in (2.1.0). The password step (POST /api/login) answers with
// a second_step instead of a session when one is needed, and sets a
// short-lived challenge cookie that the routes below take. That cookie opens
// nothing else: authGate does not read it, so a half-finished sign-in reaches
// no other route.

const challengeCookie = "tessera_signin"

func (s *Server) setChallengeCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: challengeCookie, Value: token,
		// /api covers /api/login/... and its /api/v1 alias.
		Path: "/api", HttpOnly: true, Secure: s.tls.Enabled,
		// Strict: the second step only ever comes from Tessera's own page.
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int((10 * time.Minute).Seconds()),
	})
}

func clearChallengeCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: challengeCookie, Value: "", Path: "/api", HttpOnly: true, MaxAge: -1})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.tls.Enabled,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(7 * 24 * time.Hour),
	})
}

func challengeToken(r *http.Request) string {
	if c, err := r.Cookie(challengeCookie); err == nil {
		return c.Value
	}
	return ""
}

// writeSignIn answers a completed sign-in step: a session, or the next step.
func (s *Server) writeSignIn(w http.ResponseWriter, res account.SignInResult) {
	out := map[string]any{"username": res.User.Username}
	if res.RecoveryLeft >= 0 {
		out["recovery_codes_left"] = res.RecoveryLeft
	}
	if res.Token == "" {
		s.setChallengeCookie(w, res.Challenge)
		out["second_step"] = string(res.Next)
		if res.RecoveryOnly {
			out["recovery_only"] = true
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	clearChallengeCookie(w)
	s.setSessionCookie(w, res.Token)
	out["role"] = string(res.User.Role)
	if res.RecoveryCodes != nil {
		out["recovery_codes"] = res.RecoveryCodes
	}
	writeJSON(w, http.StatusOK, out)
}

// stepErr is a refused second step: why, in words and as a reason the page
// can act on ("expired" means start again with the password).
func stepErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, account.ErrChallenge):
		clearChallengeCookie(w)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error(), "reason": "expired"})
	case errors.Is(err, account.ErrBadCode):
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error(), "reason": "bad_code"})
	case errors.Is(err, account.ErrRecoveryOnly):
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error(), "reason": "recovery_only"})
	case errors.Is(err, account.ErrNotEnrolling):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "reason": "not_enrolling"})
	case errors.Is(err, account.ErrNoSecrets):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, "sign-in failed")
	}
}

// stepGate checks a second-step request's challenge and returns the
// throttle key of the account it is for, or false after answering 401.
func (s *Server) stepGate(w http.ResponseWriter, r *http.Request) (string, bool) {
	uid, ok := s.accounts.ChallengeUser(challengeToken(r))
	if !ok {
		stepErr(w, account.ErrChallenge)
		return "", false
	}
	return "user:" + strconv.FormatInt(uid, 10), true
}

// attempt is one guess at a password or code, counted before it is judged
// (see reserve): against the connecting address, and against the account
// in a table of its own, which address traffic cannot fill.
type attempt struct {
	s          *Server
	addr, acct string
}

// begin reserves an attempt, or answers 429 when either key is locked out.
// acct may be empty for the password step, which is counted by address
// only, as before.
func (s *Server) begin(w http.ResponseWriter, r *http.Request, acct string) (*attempt, bool) {
	a := &attempt{s: s, addr: clientAddr(r), acct: acct}
	keys := []throttleKey{{s.logins, a.addr}}
	if acct != "" {
		keys = append(keys, throttleKey{s.accountLogins, acct})
	}
	if wait := reserve(keys...); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts — try again shortly")
		return nil, false
	}
	return a, true
}

// passed clears both counts: the guess was right.
func (a *attempt) passed() {
	a.s.logins.succeed(a.addr)
	if a.acct != "" {
		a.s.accountLogins.succeed(a.acct)
	}
}

// settle keeps the attempt counted when err is a wrong password or code,
// and takes it back for any other outcome, which was not a guess.
func (a *attempt) settle(err error) {
	if errors.Is(err, account.ErrBadCode) || errors.Is(err, account.ErrRecoveryOnly) || errors.Is(err, account.ErrInvalidCredentials) {
		return
	}
	a.s.logins.refund(a.addr)
	if a.acct != "" {
		a.s.accountLogins.refund(a.acct)
	}
}

// throttled answers 429, without counting anything, when the address or the
// account is locked out.
func (s *Server) throttled(w http.ResponseWriter, r *http.Request, acct string) bool {
	wait := max(s.logins.retryAfter(clientAddr(r)), s.accountLogins.retryAfter(acct))
	if wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts — try again shortly")
		return false
	}
	return true
}

func decodeCode(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return "", false
	}
	return req.Code, true
}

// handleLoginCode is the code step: an authenticator code or a recovery code.
func (s *Server) handleLoginCode(w http.ResponseWriter, r *http.Request) {
	userKey, ok := s.stepGate(w, r)
	if !ok {
		return
	}
	code, ok := decodeCode(w, r)
	if !ok {
		return
	}
	a, ok := s.begin(w, r, userKey)
	if !ok {
		return
	}
	res, err := s.accounts.SubmitCode(r.Context(), challengeToken(r), code)
	if err != nil {
		a.settle(err)
		stepErr(w, err)
		return
	}
	if res.Token != "" {
		a.passed()
	} else {
		a.settle(nil) // a right recovery code, going on to enrollment
	}
	s.writeSignIn(w, res)
}

// handleLoginEnroll starts the enrollment step: the secret, its otpauth://
// link, and the link drawn as a QR code.
func (s *Server) handleLoginEnroll(w http.ResponseWriter, r *http.Request) {
	userKey, ok := s.stepGate(w, r)
	if !ok || !s.throttled(w, r, userKey) {
		return
	}
	e, err := s.accounts.StartEnroll(r.Context(), challengeToken(r))
	if err != nil {
		stepErr(w, err)
		return
	}
	s.writeEnrollment(w, e)
}

// handleLoginEnrollConfirm finishes the enrollment step with the first code
// and signs in. The answer carries the recovery codes, once.
func (s *Server) handleLoginEnrollConfirm(w http.ResponseWriter, r *http.Request) {
	userKey, ok := s.stepGate(w, r)
	if !ok {
		return
	}
	code, ok := decodeCode(w, r)
	if !ok {
		return
	}
	a, ok := s.begin(w, r, userKey)
	if !ok {
		return
	}
	res, err := s.accounts.ConfirmEnroll(r.Context(), challengeToken(r), code)
	if err != nil {
		a.settle(err)
		stepErr(w, err)
		return
	}
	a.passed()
	s.writeSignIn(w, res)
}

func (s *Server) writeEnrollment(w http.ResponseWriter, e account.Enrollment) {
	svg, err := qrSVG(e.URI, "QR code for your authenticator app")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not draw the QR code")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": e.Secret, "uri": e.URI, "qr_svg": svg})
}

// ── your account ─────────────────────────────────────────────────────────────

// selfStep is the common front of the Your account routes: a signed-in user,
// throttled like a sign-in, since each takes a password or a code.
func (s *Server) selfStep(w http.ResponseWriter, r *http.Request, dst any) (principal, *attempt, bool) {
	p, ok := principalFrom(r.Context())
	if !ok || !p.session {
		writeErr(w, http.StatusForbidden, "not a user session")
		return principal{}, nil, false
	}
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return principal{}, nil, false
	}
	a, ok := s.begin(w, r, "self:"+p.username)
	if !ok {
		return principal{}, nil, false
	}
	return p, a, true
}

type proofReq struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

// selfErr answers a refused Your account change. A wrong password or code
// stays counted against the throttle; anything else is taken back.
func (s *Server) selfErr(w http.ResponseWriter, a *attempt, err error) {
	a.settle(err)
	switch {
	case errors.Is(err, account.ErrInvalidCredentials), errors.Is(err, account.ErrBadCode):
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "the password or code is not right", "reason": "bad_proof"})
	case errors.Is(err, account.ErrRecoveryOnly):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "reason": "recovery_only"})
	case errors.Is(err, account.ErrTwoStepRequired):
		writeErr(w, http.StatusForbidden, err.Error())
	default:
		stepErr(w, err)
	}
}

// handleSelfTwoStepSetup starts setting up, or replacing, the caller's
// authenticator app. Nothing changes until it is confirmed.
func (s *Server) handleSelfTwoStepSetup(w http.ResponseWriter, r *http.Request) {
	var req proofReq
	p, a, ok := s.selfStep(w, r, &req)
	if !ok {
		return
	}
	e, err := s.accounts.BeginSelfEnroll(r.Context(), p.username, req.Password, req.Code)
	if err != nil {
		s.selfErr(w, a, err)
		return
	}
	a.passed()
	s.writeEnrollment(w, e)
}

// handleSelfTwoStepConfirm turns two-step sign-in on with the first code.
func (s *Server) handleSelfTwoStepConfirm(w http.ResponseWriter, r *http.Request) {
	var req proofReq
	p, a, ok := s.selfStep(w, r, &req)
	if !ok {
		return
	}
	codes, err := s.accounts.ConfirmSelfEnroll(r.Context(), p.username, sessionToken(r), req.Code)
	if err != nil {
		s.selfErr(w, a, err)
		return
	}
	a.passed()
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes, "other_sessions_ended": true})
}

// handleSelfTwoStepDisable turns two-step sign-in off (not for administrators).
func (s *Server) handleSelfTwoStepDisable(w http.ResponseWriter, r *http.Request) {
	var req proofReq
	p, a, ok := s.selfStep(w, r, &req)
	if !ok {
		return
	}
	if err := s.accounts.DisableTwoStep(r.Context(), p.username, sessionToken(r), req.Password, req.Code); err != nil {
		s.selfErr(w, a, err)
		return
	}
	a.passed()
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "other_sessions_ended": true})
}

// handleSelfRecoveryCodes replaces the caller's recovery codes, given a
// current authenticator code.
func (s *Server) handleSelfRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var req proofReq
	p, a, ok := s.selfStep(w, r, &req)
	if !ok {
		return
	}
	codes, err := s.accounts.RegenerateRecoveryCodes(r.Context(), p.username, req.Code)
	if err != nil {
		s.selfErr(w, a, err)
		return
	}
	a.passed()
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

// handleResetUserTwoStep clears another account's two-step sign-in (admin).
// Your own goes through Your account, which asks for your password.
func (s *Server) handleResetUserTwoStep(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	users, err := s.accounts.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, u := range users {
		if u.ID == id && p.session && u.Username == p.username {
			writeErr(w, http.StatusBadRequest, "reset your own two-step sign-in under Your account")
			return
		}
	}
	if _, err := s.accounts.ResetTwoStep(r.Context(), p.username, id); errors.Is(err, account.ErrUserNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "sessions_ended": true})
}
