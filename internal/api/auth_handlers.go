package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/breed007/Tessera/internal/account"
)

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password string }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	// Counted before it is judged, so a parallel burst cannot slip past
	// the lockout; taken back for a right password that goes on to the
	// second step, whose own attempts are counted there.
	a, ok := s.begin(w, r, "")
	if !ok {
		return
	}
	res, err := s.accounts.SignIn(r.Context(), req.Username, req.Password)
	if err != nil {
		a.settle(err)
		if errors.Is(err, account.ErrAmbiguousName) {
			writeErr(w, http.StatusUnauthorized, "this user name matches more than one account; type it exactly as it was created, or ask an administrator to rename one")
			return
		}
		if errors.Is(err, account.ErrInvalidCredentials) {
			writeErr(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
		if errors.Is(err, account.ErrTwoStepUnreadable) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "reason": "two_step_unreadable"})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The address's failures are cleared only when the whole sign-in is
	// done; a right password alone must not reset the count for the codes.
	if res.Token != "" {
		a.passed()
	} else {
		a.settle(nil)
	}
	s.writeSignIn(w, res)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.accounts.Logout(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
	clearChallengeCookie(w)
	clearPrefsCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	// Interface preferences (2.0): the defaults for anything without an account
	// behind it, so the UI always has a complete set to apply.
	prefs := account.DefaultPreferences()
	var twoStep *account.TwoStepStatus
	if p.session {
		var err error
		if prefs, err = s.accounts.Preferences(r.Context(), p.username); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read preferences")
			return
		}
		st, err := s.accounts.TwoStep(r.Context(), p.username)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read two-step sign-in")
			return
		}
		twoStep = &st
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":          p.username,
		"role":              string(p.role),
		"is_admin":          p.role == account.RoleAdmin,
		"can_edit":          account.CanEdit(p.role), // admin or operator: may curate inventory
		"can_store_secrets": s.settings.CanStoreSecrets(),
		"tls":               s.tls.Enabled,
		"preferences":       prefs,
		// Two-step sign-in for a signed-in account; null for a token.
		"two_step": twoStep,
	})
}

// handlePutPreferences updates the caller's own interface preferences. There
// is no user id in the path: the account is always the signed-in one, so no
// role can reach another user's preferences, and every role (viewer included)
// may change its own. Unknown fields are refused so a typo is an error, not a
// silent no-op.
func (s *Server) handlePutPreferences(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r.Context())
	if !ok || !p.session {
		writeErr(w, http.StatusForbidden, account.ErrNoUser.Error())
		return
	}
	var patch account.PreferencesPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON: "+err.Error())
		return
	}
	// One object and nothing after it: a second value would otherwise be
	// silently ignored.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "bad JSON: unexpected data after the object")
		return
	}
	prefs, err := s.accounts.SetPreferences(r.Context(), p.username, patch)
	switch {
	case errors.Is(err, account.ErrInvalidPreference):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, account.ErrNoUser):
		writeErr(w, http.StatusForbidden, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "could not save preferences")
		return
	}
	writeJSON(w, http.StatusOK, prefs)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	// Only a signed-in user has a password to change. A named API token
	// carries "token:<name>" and the open mode "insecure", neither of which
	// is an account, so the check is on the session, not on the name.
	p, ok := principalFrom(r.Context())
	if !ok || !p.session {
		writeErr(w, http.StatusForbidden, "not a user session")
		return
	}
	var req struct{ Current, New string }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	if err := s.accounts.ChangePassword(r.Context(), p.username, sessionToken(r), req.Current, req.New); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "other_sessions_ended": true})
}

// handleLogoutOthers ends every session of the signed-in account except the
// one making the request ("Sign out everywhere else" in Your account). There
// is no session list to pick from; this is the whole-account answer to a
// browser left signed in somewhere.
func (s *Server) handleLogoutOthers(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r.Context())
	if !ok || !p.session {
		writeErr(w, http.StatusForbidden, "not a user session")
		return
	}
	if err := s.accounts.LogoutOthers(r.Context(), sessionToken(r)); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	s.auditf(r.Context(), p, "user.logout_others", "self")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// sessionToken is the request's session cookie, or "" without one.
func sessionToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie); err == nil {
		return c.Value
	}
	return ""
}
