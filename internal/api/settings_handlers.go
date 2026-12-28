package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/alert"
	"github.com/breed007/Tessera/internal/collector/active"
	"github.com/breed007/Tessera/internal/collector/dns"
	"github.com/breed007/Tessera/internal/collector/fingerbank"
	"github.com/breed007/Tessera/internal/collector/proxmox"
	"github.com/breed007/Tessera/internal/collector/unifi"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/redact"
	"github.com/breed007/Tessera/internal/settings"
)

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	editable, flags, err := s.settings.Current(r.Context(), s.base)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"editable":    editable,
		"secrets_set": flags,
		// Secrets the service's environment supplies. One that is not also
		// stored is shown as set there, and Settings cannot change it.
		"secrets_env":             settings.EnvSecretFlags(s.base.Secrets),
		"can_store_secrets":       s.settings.CanStoreSecrets(),
		"restart_pending":         s.restartPending.Load(),
		"secret_decrypt_failures": s.settings.DecryptFailures(r.Context()),
		// Where this install keeps its data (2.0 U7, Settings > About). Paths
		// on the server, not secrets; admin-only like the rest of this.
		"data_dir": s.dataDir,
		// Values in effect that the sweep cannot use, kept until changed.
		"scan_warnings": nonNil(settings.ScanWarnings(editable)),
		"database":      s.databaseLabel(),
	})
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Editable settings.Editable     `json:"editable"`
		Secrets  settings.SecretsInput `json:"secrets"`
		// ConfirmBroad is the second yes for a newly added scan range wider
		// than a /22, as an exclusion's is for a wide range.
		ConfirmBroad bool `json:"confirm_broad"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	current, _, err := s.settings.Current(r.Context(), s.cfg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	checked, warnings, err := settings.CheckScan(req.Editable, current, req.ConfirmBroad)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Editable = checked
	if warnings == nil {
		warnings = []string{}
	}
	if err := s.settings.SaveEditable(r.Context(), req.Editable); err != nil {
		if errors.Is(err, settings.ErrInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.settings.CanStoreSecrets() {
		if err := s.settings.SaveSecrets(r.Context(), req.Secrets); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.restartPending.Store(true)
	_ = s.accounts.Audit(r.Context(), p.username, "settings.update", "")
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "restart_required": true, "warnings": warnings})
}

// ── users ────────────────────────────────────────────────────────────────────

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	users, err := s.accounts.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// two_step_state adds "unreadable" to the on/off of two_step: a key
	// stored but not readable with this server's secret.key.
	type listed struct {
		account.User
		TwoStepState string `json:"two_step_state"`
	}
	out := make([]listed, 0, len(users))
	for _, u := range users {
		out = append(out, listed{User: u, TwoStepState: s.accounts.UserTwoStep(u)})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Username, Password, Role string
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	if err := s.accounts.CreateUser(r.Context(), p.username, req.Username, req.Password, account.Role(req.Role)); errors.Is(err, account.ErrUserExists) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	// A field left out keeps its value: a body with only a role or only a
	// password must not blank the user name.
	var req struct {
		Username, Role *string
		Password       string
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	users, err := s.accounts.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var cur *account.User
	for i := range users {
		if users[i].ID == id {
			cur = &users[i]
		}
	}
	if cur == nil {
		writeErr(w, http.StatusNotFound, account.ErrUserNotFound.Error())
		return
	}
	name, role := cur.Username, cur.Role
	if req.Username != nil {
		name = *req.Username
	}
	if req.Role != nil {
		role = account.Role(*req.Role)
	}
	if err := s.accounts.UpdateUser(r.Context(), p.username, id, name, role, req.Password); errors.Is(err, account.ErrUserExists) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad id")
		return
	}
	if err := s.accounts.DeleteUser(r.Context(), p.username, id); errors.Is(err, account.ErrUserNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	} else if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ── connection tests ─────────────────────────────────────────────────────────

func (s *Server) handleTestUniFi(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		BaseURL    string `json:"base_url"`
		PathPrefix string `json:"path_prefix"`
		Site       string `json:"site"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		APIKey     string `json:"api_key"`
		VerifyTLS  bool   `json:"verify_tls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	// A blank credential means "test with the saved one" (2.0 U7): secrets
	// are write-only in the UI, so the form never holds them. Either way of
	// signing in falls back as a whole, so a typed key is never mixed with a
	// saved password.
	if req.Username == "" && req.Password == "" && req.APIKey == "" {
		saved := s.savedSecrets(r)
		req.Username, req.Password, req.APIKey = saved.UniFiUsername, saved.UniFiPassword, saved.UniFiAPIKey
	}
	ctx, cancel := contextWithTimeout(r, 20*time.Second)
	defer cancel()
	if err := preflightURL(ctx, req.BaseURL); err != nil {
		testResult(w, "", err)
		return
	}
	n, err := unifi.Test(ctx, unifi.Config{
		BaseURL: req.BaseURL, PathPrefix: req.PathPrefix, Site: req.Site, VerifyTLS: req.VerifyTLS,
		Auth: unifi.Auth{Username: req.Username, Password: req.Password, APIKey: req.APIKey},
	})
	testResult(w, fmtTestUniFi(n), err)
}

func (s *Server) handleTestSNMP(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		IP        string `json:"ip"`
		Community string `json:"community"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	ctx, cancel := contextWithTimeout(r, 5*time.Second)
	defer cancel()
	if err := preflightHost(ctx, req.IP); err != nil {
		testResult(w, "", err)
		return
	}
	// The test is a packet on the wire. Until the controller's honeypot list
	// has been read, the address could be a honeypot nobody has excluded yet.
	if s.probeReady != nil && !s.probeReady() {
		testResult(w, "", errors.New("waiting for the controller's honeypot list before sending probes; try again in a minute"))
		return
	}
	name, err := active.TestSNMP(ctx, s.exclusions, req.IP, req.Community)
	testResult(w, "sysName: "+name, err)
}

func (s *Server) handleTestProxmox(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Index     int    `json:"index"` // which instance's saved secret to fall back to
		BaseURL   string `json:"base_url"`
		VerifyTLS bool   `json:"verify_tls"`
		AuthMode  string `json:"auth_mode"` // "token" | "password"
		Username  string `json:"username"`
		Token     string `json:"token"`
		Password  string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	auth := proxmox.Auth{}
	if req.AuthMode == "password" {
		auth.Username = req.Username
		auth.Password = req.Password
		if auth.Password == "" && req.Index >= 0 && req.Index < config.MaxProxmoxInstances {
			auth.Password = s.savedSecrets(r).ProxmoxPasswords[req.Index] // fall back to the saved secret
		}
	} else {
		auth.Token = req.Token
		if auth.Token == "" && req.Index >= 0 && req.Index < config.MaxProxmoxInstances {
			auth.Token = s.savedSecrets(r).ProxmoxTokens[req.Index]
		}
	}
	ctx, cancel := contextWithTimeout(r, 20*time.Second)
	defer cancel()
	if err := preflightURL(ctx, req.BaseURL); err != nil {
		testResult(w, "", err)
		return
	}
	n, err := proxmox.Test(ctx, proxmox.Config{BaseURL: req.BaseURL, VerifyTLS: req.VerifyTLS, Auth: auth})
	testResult(w, fmt.Sprintf("%d node(s)", n), err)
}

func (s *Server) handleTestDNS(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Type  string `json:"type"`
		URL   string `json:"url"`
		User  string `json:"user"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	tok := req.Token
	if tok == "" {
		tok = s.savedSecrets(r).DNSServerToken
	}
	ctx, cancel := contextWithTimeout(r, 15*time.Second)
	defer cancel()
	if err := preflightURL(ctx, req.URL); err != nil {
		testResult(w, "", err)
		return
	}
	n, err := dns.TestServer(ctx, dns.Config{ServerType: req.Type, ServerURL: req.URL, ServerUser: req.User, ServerToken: tok})
	testResult(w, fmt.Sprintf("%d DNS record(s)", n), err)
}

func (s *Server) handleTestFingerbank(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	ctx, cancel := contextWithTimeout(r, 15*time.Second)
	defer cancel()
	// DNS pre-flight: if the host can't resolve the API name, say so plainly
	// rather than surfacing Go's resolver-blaming lookup error.
	if err := preflightResolve(ctx, fingerbank.APIHost); err != nil {
		testResult(w, "", err)
		return
	}
	key := req.Key
	if key == "" {
		key = s.savedSecrets(r).FingerbankKey
	}
	if key == "" {
		testResult(w, "", errorString("no API key set; enter one to test it"))
		return
	}
	testResult(w, "API key accepted", fingerbank.TestKey(ctx, key))
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	_ = s.accounts.Audit(r.Context(), p.username, "restart", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "restarting"})
	if s.onRestart != nil {
		go func() { time.Sleep(300 * time.Millisecond); s.onRestart() }()
	}
}

// handleTestAlert sends a one-off test notification to the given destination
// (or the saved one if no URL is supplied), so the operator can verify alerts
// before relying on them.
func (s *Server) handleTestAlert(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Kind string `json:"kind"`
		URL  string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	url := req.URL
	if url == "" {
		url = s.savedSecrets(r).AlertWebhookURL // fall back to the saved secret
	}
	if url == "" {
		testResult(w, "", errNoAlertURL)
		return
	}
	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()
	if err := preflightURL(ctx, url); err != nil {
		testResult(w, "", webhookError(err, url))
		return
	}
	ev := alert.Event{Type: "test", Title: "Test", Message: "✅ Tessera test alert — notifications are working.", At: time.Now()}
	testResult(w, "sent", webhookError(alert.Notify(ctx, nil, req.Kind, url, ev), url))
}

// webhookURLs matches any http or https URL in an error message.
var webhookURLs = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)

// webhookError cuts every URL in a webhook test's error down to its scheme
// and host. A chat webhook's path is its credential (the channel and its
// signing token), so the general redactor, which keeps paths, is not enough
// here. The path is also removed where it appears on its own.
func webhookError(err error, raw string) error {
	if err == nil {
		return nil
	}
	msg := webhookURLs.ReplaceAllStringFunc(err.Error(), func(m string) string {
		if u, perr := neturl.Parse(m); perr == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
		return "the webhook URL"
	})
	if u, perr := neturl.Parse(raw); perr == nil && len(u.Path) > 1 {
		msg = strings.ReplaceAll(msg, u.Path, "")
	}
	return errors.New(msg)
}

var errNoAlertURL = errorString("no webhook URL set — enter one and save, or type one to test")

type errorString string

func (e errorString) Error() string { return string(e) }

// savedSecrets is the credentials as they stand now, for a connection test
// with a blank field: stored ones, including any saved or cleared since the
// daemon started, over the environment's.
func (s *Server) savedSecrets(r *http.Request) config.Secrets {
	eff, err := s.settings.Effective(r.Context(), s.base)
	if err != nil {
		return s.base.Secrets
	}
	return eff.Secrets
}

// testResult writes a connection test's outcome. Every error goes through
// the same redaction as a collector's (2.0 U6): the clients redact at the
// source, and this covers any path that does not.
func testResult(w http.ResponseWriter, ok string, err error) {
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": redact.Text(err.Error())})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "detail": ok})
}

func fmtTestUniFi(n int) string { return "connected; " + strconv.Itoa(n) + " clients visible" }

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
