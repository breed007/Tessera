package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"time"
)

// setupFailDelay is the pause before answering a wrong setup token.
const setupFailDelay = 250 * time.Millisecond

// handleSetupStatus tells the UI whether to show the first-run wizard. Always
// public so the SPA can decide between the setup form and the login form.
func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"first_run":      s.firstRun.Load(),
		"token_required": s.setupToken != "",
		"tls":            s.tls.Enabled,
	})
}

// handleSetup completes first-run setup: validate the one-time token, create the
// first admin, then auto-login so the operator goes straight in. Available only
// while unconfigured (closes as soon as an account exists).
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !s.firstRun.Load() {
		writeErr(w, http.StatusGone, "already configured")
		return
	}
	// Wrong setup tokens are throttled per client like failed sign-ins, and
	// each one is answered after a short pause, so the token cannot be
	// guessed at speed while the install waits for its first admin.
	client := clientAddr(r)
	if wait := s.setups.retryAfter(client); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "too many wrong setup tokens; wait a minute and try again")
		return
	}
	var req struct{ Token, Username, Password string }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	// A token is required whenever one was issued (the default since 2.0);
	// with api.require_setup_token off, the first visitor creates the admin.
	if s.setupToken != "" && !ctEqual(req.Token, s.setupToken) {
		s.setups.fail(client)
		time.Sleep(setupFailDelay)
		writeErr(w, http.StatusUnauthorized, "invalid setup token")
		return
	}
	s.setups.succeed(client)
	if err := s.accounts.CreateFirstAdmin(r.Context(), req.Username, req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.firstRun.Store(false)
	if s.setupFile != "" && s.checkDataDir() == nil {
		_ = os.Remove(s.setupFile)
	}
	s.log.Info("first-run setup complete", "admin", req.Username)

	// Sign the new administrator in. Two-step sign-in is required for
	// administrators, so this goes on to setting up an authenticator app
	// before any session exists; the answer carries second_step: "enroll".
	res, err := s.accounts.SignIn(r.Context(), req.Username, req.Password)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	s.writeSignIn(w, res)
}
