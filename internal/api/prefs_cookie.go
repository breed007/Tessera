package api

import (
	"net/http"
	"strings"
)

// prefsCookie carries a signed-in account's saved interface preferences to the
// page's first paint. appearance.js runs from <head> before the body is drawn,
// but the account's choice otherwise arrives only with GET /api/v1/me, after
// the first frame; a browser that has never seen the account would paint the
// System theme and then switch. The strict CSP rules out an inline script, so
// the server sets this cookie on the document response and appearance.js
// reads it from document.cookie.
//
// It holds only the three preference words ("dark.large.compact"), never
// anything about the session, so it is readable by script on purpose.
const prefsCookie = "tessera_prefs"

// withPrefsCookie sets or clears prefsCookie on requests for the UI document.
// It is set only for a session whose account has saved preferences; anything
// else clears a cookie left by an earlier account, so the sign-in page does
// not wear the last user's theme from the server's side.
func (s *Server) withPrefsCookie(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/index.html") {
			if v := s.savedPrefs(r); v != "" {
				http.SetCookie(w, &http.Cookie{Name: prefsCookie, Value: v, Path: "/", Secure: s.tls.Enabled, SameSite: http.SameSiteLaxMode})
			} else if _, err := r.Cookie(prefsCookie); err == nil {
				clearPrefsCookie(w)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// savedPrefs returns the cookie value for the request's session, or "" when
// there is no session or the account has never saved a choice.
func (s *Server) savedPrefs(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil || s.accounts == nil {
		return ""
	}
	user, _, ok := s.accounts.Session(r.Context(), c.Value)
	if !ok {
		return ""
	}
	p, err := s.accounts.Preferences(r.Context(), user)
	if err != nil || p.UpdatedAt == nil {
		return ""
	}
	return strings.Join([]string{p.Appearance, p.TextSize, p.Density}, ".")
}

func clearPrefsCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: prefsCookie, Value: "", Path: "/", MaxAge: -1})
}
