package api

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/breed007/Tessera/internal/account"
)

// §M10 auth: a cookie session (from the login page) OR an admin bearer token
// (for automation). Three roles — admin (everything, incl. settings/credentials,
// users, tokens, restore), operator (inventory curation only), viewer (read-only).
// Static UI assets are public (they hold no data); /api/* requires auth.

const sessionCookie = "tessera_session"

type principal struct {
	username string
	role     account.Role
	// session is true only for a signed-in user (cookie). API tokens and the
	// insecure open mode carry a name but have no account behind them, so
	// anything stored per user (preferences) refuses them on this flag rather
	// than on the shape of the name.
	session bool
}

type ctxKey int

const principalKey ctxKey = 1

func principalFrom(ctx context.Context) (principal, bool) {
	p, ok := ctx.Value(principalKey).(principal)
	return p, ok
}

// principal resolves the request's identity from a session cookie or bearer token.
func (s *Server) principal(r *http.Request) (principal, bool) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if user, role, ok := s.accounts.Session(r.Context(), c.Value); ok {
			return principal{username: user, role: role, session: true}, true
		}
	}
	presented := bearerToken(r)
	if s.token != "" && presented != "" && ctEqual(presented, s.token) {
		return principal{username: "api-token", role: account.RoleAdmin}, true
	}
	// Named, revocable API tokens (for dashboards, sync jobs and scripts).
	if presented != "" {
		if name, role, ok := s.accounts.VerifyAPIToken(r.Context(), presented); ok {
			return principal{username: "token:" + name, role: role}, true
		}
	}
	return principal{}, false
}

// bearerToken pulls the API token from either the Authorization: Bearer header
// or the X-API-Token header.
func bearerToken(r *http.Request) string {
	if rest, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); found {
		return rest
	}
	return r.Header.Get("X-API-Token")
}

// publicPath reports whether a path is reachable without authentication: static
// UI, login, and (only while unconfigured) the first-run setup endpoints.
func (s *Server) publicPath(path string) bool {
	if path != "/api" && !strings.HasPrefix(path, "/api/") {
		return true // static UI assets (hold no data)
	}
	switch path {
	case "/api/login", "/api/setup/status", "/api/version", "/api/openapi.json":
		return true
	case "/api/login/code", "/api/login/enroll", "/api/login/enroll/confirm":
		// The second step of a sign-in: these take the challenge cookie
		// from the password step, never a session, and open nothing else.
		return true
	case "/api/setup":
		return s.firstRun.Load()
	}
	return false
}

// authGate enforces authentication for non-public /api/* routes. When
// allow_insecure is set, the API is fully open (a deliberate escape hatch).
func (s *Server) authGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// API answers (inventory, settings, the backup file) are never kept
		// by the browser or a proxy cache, where the next user of a shared
		// machine could read them after sign-out.
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if s.allowInsecure || s.publicPath(r.URL.Path) {
			// Even when open, attach an admin principal so write handlers work.
			if s.allowInsecure {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey, principal{username: "insecure", role: account.RoleAdmin})))
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		p, ok := s.principal(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey, p)))
	})
}

// requireAdmin writes 403 and returns false if the caller isn't an admin. Use it
// for anything touching credentials, accounts, or the instance itself: settings
// (its connection tests send stored secrets to a supplied URL), users, API
// tokens, backup/restore, restart, audit, system health.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (principal, bool) {
	p, ok := principalFrom(r.Context())
	if !ok || p.role != account.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admin role required")
		return principal{}, false
	}
	return p, true
}

// requireOperator writes 403 and returns false unless the caller may edit
// inventory data (admin or operator). Use it for curation: annotate, tag,
// create, merge, resolve conflicts, suppress findings, rescan, forget.
func (s *Server) requireOperator(w http.ResponseWriter, r *http.Request) (principal, bool) {
	p, ok := principalFrom(r.Context())
	if !ok || !account.CanEdit(p.role) {
		writeErr(w, http.StatusForbidden, "operator or admin role required")
		return principal{}, false
	}
	return p, true
}

// auditf records a data-changing action against the audit log (best-effort — an
// audit failure must never fail the operation). With more than one role able to
// mutate inventory, "who forgot this device?" needs an answer.
func (s *Server) auditf(ctx context.Context, who principal, action, format string, args ...any) {
	_ = s.accounts.Audit(ctx, who.username, action, fmt.Sprintf(format, args...))
}

func ctEqual(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// isLoopbackAddr reports whether listenAddr binds only the loopback interface.
func isLoopbackAddr(listenAddr string) bool {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		host = listenAddr
	}
	switch host {
	case "", "0.0.0.0", "::", "*":
		return false
	case "localhost":
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
