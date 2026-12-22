package api

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/account"
)

// maxTokenName bounds a token's name; it is a label, not a document.
const maxTokenName = 100

// maxTokenDays bounds a token's expiry, as exclusions bound theirs.
const maxTokenDays = 3650

//go:embed openapi.json
var openAPISpec []byte

// handleOpenAPI serves the API contract (the shape only — no data), so consumers
// can generate clients. Public.
func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(openAPISpec)
}

// handleListTokens returns the API tokens (metadata only — never the secret).
func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	toks, err := s.accounts.ListAPITokens(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if toks == nil {
		toks = []account.APIToken{}
	}
	writeJSON(w, http.StatusOK, toks)
}

// handleCreateToken mints a named API token and returns the plaintext ONCE.
func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
		Role string `json:"role"`
		// ExpiresInDays, when above zero, ends the token that many days from
		// now (2.0 U7). Absent or zero: the token works until it is revoked.
		ExpiresInDays int `json:"expires_in_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	role := account.Role(req.Role)
	if role == "" {
		role = account.RoleViewer // default consumers to read-only
	}
	if !account.ValidRole(role) {
		writeErr(w, http.StatusBadRequest, "role must be admin, operator or viewer")
		return
	}
	if len(req.Name) > maxTokenName {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("name is too long (at most %d characters)", maxTokenName))
		return
	}
	var expires *time.Time
	switch {
	case req.ExpiresInDays < 0 || req.ExpiresInDays > maxTokenDays:
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("expires_in_days must be between 1 and %d, or left out for no expiry", maxTokenDays))
		return
	case req.ExpiresInDays > 0:
		e := time.Now().UTC().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expires = &e
	}
	plaintext, t, err := s.accounts.CreateAPIToken(r.Context(), req.Name, role, who.username, expires)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out := map[string]any{"id": t.ID, "name": t.Name, "role": t.Role, "token": plaintext}
	if t.ExpiresAt != nil {
		out["expires_at"] = t.ExpiresAt
	}
	writeJSON(w, http.StatusOK, out)
}

// handleDeleteToken revokes an API token.
func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if err := s.accounts.DeleteAPIToken(r.Context(), who.username, id); errors.Is(err, account.ErrTokenNotFound) {
		writeErr(w, http.StatusNotFound, "no such API token")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
