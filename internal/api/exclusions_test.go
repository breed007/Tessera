package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

const (
	exMACa = "00:00:5e:00:53:01"
	exMACb = "00:00:5e:00:53:02"
	exIPa  = "192.0.2.10"
	exIPb  = "192.0.2.20"
)

type exclusionHarness struct {
	t        *testing.T
	url      string
	st       *sqlite.Store
	accounts *account.Manager
	operator string
	viewer   string

	mu      sync.Mutex
	rescans [][]netip.Addr

	notReady atomic.Bool // the controller's first honeypot sync has not happened

	recon *reconcile.Reconciler
}

// rebuild reconciles after a test records more observations.
func (h *exclusionHarness) rebuild() {
	h.t.Helper()
	if _, err := h.recon.Rebuild(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

// record writes one active-probe observation about an address.
func (h *exclusionHarness) record(ip string, attr observation.Attribute, value string) {
	h.t.Helper()
	sink := observation.NewSink("seed", h.st)
	if _, err := sink.Record(context.Background(), observation.SourceActiveTCP, observation.SubjectIPv4, ip, attr, value, 75, observation.At(time.Now().Add(-time.Minute))); err != nil {
		h.t.Fatal(err)
	}
}

func newExclusionHarness(t *testing.T, opts ...func(*Options)) *exclusionHarness {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "excl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-time.Minute)
	sink := observation.NewSink("seed", st)
	for _, h := range [][2]string{{exMACa, exIPa}, {exMACb, exIPb}} {
		if _, err := sink.Record(ctx, observation.SourcePassiveARP, observation.SubjectMAC, h[0], observation.AttrIPBinding, h[1], 95, observation.At(t0)); err != nil {
			t.Fatal(err)
		}
	}
	recon := reconcile.New(st, nil, reconcile.Params{})
	if _, err := recon.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	h := &exclusionHarness{t: t, st: st, accounts: account.NewManager(st), recon: recon}
	cipher, _ := secret.New(secret.GenerateKey())
	o := Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: h.accounts,
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st,
		Reconcile: func(ctx context.Context) error { _, e := recon.Rebuild(ctx); return e },
		Rescan: func(_ context.Context, targets []netip.Addr) error {
			h.mu.Lock()
			h.rescans = append(h.rescans, targets)
			h.mu.Unlock()
			return nil
		},
		ProbeReady: func() bool { return !h.notReady.Load() },
	}
	for _, f := range opts {
		f(&o)
	}
	srv := New(o)
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	h.url = ts.URL
	h.operator, h.viewer = h.mint("operator"), h.mint("viewer")
	return h
}

func (h *exclusionHarness) mint(role string) string {
	r := authPost(h.t, h.url+"/api/tokens", map[string]any{"name": "t-" + role, "role": role})
	defer r.Body.Close()
	var out struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&out)
	if out.Token == "" {
		h.t.Fatalf("no %s token", role)
	}
	return out.Token
}

func (h *exclusionHarness) do(tok, method, path string, body any) (int, string) {
	h.t.Helper()
	var rdr io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.url+path, rdr)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (h *exclusionHarness) create(tok string, body map[string]any) (int, exclusionView) {
	h.t.Helper()
	code, out := h.do(tok, "POST", "/api/v1/exclusions", body)
	var v exclusionView
	_ = json.Unmarshal([]byte(out), &v)
	return code, v
}

func (h *exclusionHarness) list(tok string) []exclusionView {
	h.t.Helper()
	code, out := h.do(tok, "GET", "/api/v1/exclusions", nil)
	if code != 200 {
		h.t.Fatalf("list → %d %s", code, out)
	}
	var v []exclusionView
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		h.t.Fatal(err)
	}
	return v
}

func (h *exclusionHarness) hosts(query string) []HostRow {
	h.t.Helper()
	code, out := h.do(testToken, "GET", "/api/v1/hosts"+query, nil)
	if code != 200 {
		h.t.Fatalf("hosts → %d", code)
	}
	var rows []HostRow
	_ = json.Unmarshal([]byte(out), &rows)
	return rows
}

func TestExclusionsRBACAndAudit(t *testing.T) {
	h := newExclusionHarness(t)
	ex := map[string]any{"target": exIPa, "reach": "no-probe", "reason": "fragile device"}

	if code, _ := h.create(h.viewer, ex); code != http.StatusForbidden {
		t.Errorf("viewer create → %d, want 403", code)
	}
	code, made := h.create(h.operator, ex)
	if code != http.StatusCreated || made.ID == 0 || made.Origin != entity.OriginOperator || made.State != "active" || made.CreatedBy != "token:t-operator" {
		t.Fatalf("operator create → %d %+v", code, made)
	}
	if got := h.list(h.viewer); len(got) != 1 || got[0].Reason != "fragile device" {
		t.Errorf("viewer list = %+v", got)
	}
	path := "/api/v1/exclusions/" + itoa(made.ID)
	if code, _ := h.do(h.viewer, "DELETE", path, nil); code != http.StatusForbidden {
		t.Errorf("viewer delete → %d, want 403", code)
	}
	if code, _ := h.do(h.operator, "DELETE", path, nil); code != 200 {
		t.Errorf("operator delete → %d", code)
	}
	if code, _ := h.do(h.operator, "DELETE", path, nil); code != http.StatusNotFound {
		t.Errorf("second delete → %d, want 404", code)
	}

	entries, err := h.accounts.ListAudit(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]bool{}
	for _, e := range entries {
		if strings.HasPrefix(e.Action, "exclusion.") {
			actions[e.Action] = true
			if e.Username != "token:t-operator" || !strings.Contains(e.Detail, exIPa) {
				t.Errorf("audit row %+v", e)
			}
		}
	}
	if !actions["exclusion.add"] || !actions["exclusion.delete"] || len(actions) != 2 {
		t.Errorf("audit actions = %v, want one add and one delete (refusals unaudited)", actions)
	}
}

func TestExclusionValidation(t *testing.T) {
	h := newExclusionHarness(t)
	for _, body := range []map[string]any{
		{},
		{"target": "   ", "reach": "no-probe"},
		{"target": "not a target!", "reach": "no-probe"},
		{"target": "192.0.2.5/24", "reach": "no-probe"}, // host bits
		{"target": exIPa}, // no reach
		{"target": exIPa, "reach": "everything"},
		{"target": exIPa, "reach": "no-probe", "origin": "controller"},
		{"target": exIPa, "reach": "no-probe", "origin": "suggested"},
		{"target": exIPa, "reach": "no-probe", "expires_at": "tomorrow"},
		{"target": exIPa, "reach": "no-probe", "expires_at": time.Now().Add(-time.Hour).Format(time.RFC3339)},
		{"target": exIPa, "reach": "no-probe", "expires_in_days": -1},
		{"target": exIPa, "reach": "no-probe", "expires_in_days": 99999999},
		{"target": exIPa, "reach": "no-probe", "expires_in_days": 3651},
		{"target": "0.0.0.0/0", "reach": "no-probe"}, // broad, unconfirmed
	} {
		if code, out := h.do(h.operator, "POST", "/api/v1/exclusions", body); code != http.StatusBadRequest {
			t.Errorf("POST %v → %d %s, want 400", body, code, out)
		}
	}
	if code, _ := h.do(h.operator, "POST", "/api/v1/exclusions", "not an object"); code != http.StatusBadRequest {
		t.Errorf("non-object body → %d", code)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": "0.0.0.0/0", "reach": "no-alert", "confirm_broad": true}); code != http.StatusCreated {
		t.Errorf("confirmed broad range → %d, want 201", code)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": exIPa, "reach": "no-probe", "expires_in_days": 1}); code != http.StatusCreated {
		t.Errorf("valid → %d", code)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": " " + exIPa + " ", "reach": "no-probe"}); code != http.StatusConflict {
		t.Errorf("duplicate → %d, want 409", code)
	}
	if code, _ := h.do(h.operator, "DELETE", "/api/v1/exclusions/abc", nil); code != http.StatusBadRequest {
		t.Errorf("bad id → %d", code)
	}
}

// Controller exclusions cannot be deleted through the API, and suggestions
// do nothing until an operator approves them.
func TestControllerAndSuggestedOrigins(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	ctl, _ := h.st.AddExclusion(ctx, entity.Exclusion{Target: exIPb, Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginController, CreatedAt: time.Now()})
	sug, _ := h.st.AddExclusion(ctx, entity.Exclusion{Target: exIPa, Kind: entity.TargetIP, Reach: entity.ReachHidden, Origin: entity.OriginSuggested, CreatedAt: time.Now()})

	if code, _ := h.do(h.operator, "DELETE", "/api/v1/exclusions/"+itoa(ctl), nil); code != http.StatusConflict {
		t.Errorf("delete controller exclusion → %d, want 409", code)
	}
	// Any change through the API reloads the registry, so the server now
	// holds both rows written behind its back.
	if code, _ := h.create(h.operator, map[string]any{"target": "192.0.2.99", "reach": "no-probe"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	if code, _ := h.do(h.viewer, "POST", "/api/v1/exclusions/"+itoa(sug)+"/approve", nil); code != http.StatusForbidden {
		t.Errorf("viewer approve → %d", code)
	}
	if code, _ := h.do(h.operator, "POST", "/api/v1/exclusions/"+itoa(ctl)+"/approve", nil); code != http.StatusNotFound {
		t.Errorf("approving a controller exclusion → %d, want 404", code)
	}
	states := map[int64]string{}
	for _, v := range h.list(h.operator) {
		states[v.ID] = v.State
	}
	if states[sug] != "pending" || states[ctl] != "active" {
		t.Errorf("states = %v", states)
	}
	if rows := h.hosts(""); len(rows) != 2 {
		t.Errorf("a pending hidden suggestion already hid a host: %d hosts", len(rows))
	}
	if code, _ := h.do(h.operator, "POST", "/api/v1/exclusions/"+itoa(sug)+"/approve", nil); code != 200 {
		t.Errorf("approve → %d", code)
	}
	if rows := h.hosts(""); len(rows) != 1 {
		t.Errorf("after approval the hidden host is still listed: %d hosts", len(rows))
	}
}

// Hidden devices are absent from lists and exports unless asked for.
func TestHiddenAbsentFromListsAndExports(t *testing.T) {
	h := newExclusionHarness(t)
	if code, _ := h.create(h.operator, map[string]any{"target": exMACb, "reach": "hidden", "reason": "lab bench"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	rows := h.hosts("")
	if len(rows) != 1 || rows[0].StableID != "mac:"+exMACa {
		t.Fatalf("hosts = %+v, want only the visible host", rows)
	}
	all := h.hosts("?include_hidden=true")
	if len(all) != 2 {
		t.Fatalf("include_hidden: %d hosts, want 2", len(all))
	}
	for _, r := range all {
		if r.StableID == "mac:"+exMACb && (r.Exclusion == nil || r.Exclusion.Reason != "lab bench" || !r.Ignored) {
			t.Errorf("hidden host's mark: %+v ignored=%v", r.Exclusion, r.Ignored)
		}
	}
	for _, name := range []string{"hosts.csv", "addresses.csv", "netbox-ips.csv", "phpipam-addresses.csv"} {
		_, out := h.do(testToken, "GET", "/api/v1/export/"+name, nil)
		if strings.Contains(out, exIPb) || strings.Contains(out, exMACb) {
			t.Errorf("%s exports the hidden device", name)
		}
		_, full := h.do(testToken, "GET", "/api/v1/export/"+name+"?include_hidden=1", nil)
		if !strings.Contains(full, exIPb) {
			t.Errorf("%s with include_hidden lacks the hidden device", name)
		}
	}
	// A direct request for the host by id still answers.
	if code, _ := h.do(testToken, "GET", "/api/v1/host?id=mac:"+exMACb, nil); code != 200 {
		t.Errorf("host by id → %d", code)
	}
}

// The 1.x Ignore action now creates and removes no-alert exclusions, and a
// wider exclusion that still covers the host is reported, not silently kept.
func TestIgnoredFlagMapsToExclusions(t *testing.T) {
	h := newExclusionHarness(t)
	id := "mac:" + exMACa
	if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "ignored": true}); code != 200 {
		t.Fatalf("ignore → %d %s", code, out)
	}
	got := h.list(h.viewer)
	if len(got) != 1 || got[0].Target != exMACa || got[0].Reach != entity.ReachNoAlert || got[0].Reason != ignoredReason {
		t.Fatalf("exclusions after ignore = %+v", got)
	}
	// Ignoring again does not stack a second one.
	h.do(h.operator, "POST", "/api/v1/hosts/bulk", map[string]any{"stable_ids": []string{id}, "action": "ignored"})
	if n := len(h.list(h.viewer)); n != 1 {
		t.Errorf("ignoring twice made %d exclusions", n)
	}
	var newRows []HostRow
	_, out := h.do(testToken, "GET", "/api/v1/new", nil)
	_ = json.Unmarshal([]byte(out), &newRows)
	for _, r := range newRows {
		if r.StableID == id {
			t.Error("an ignored device is still in review")
		}
	}
	// Marking it expected lifts its own Ignore.
	h.do(h.operator, "POST", "/api/v1/hosts/bulk", map[string]any{"stable_ids": []string{id}, "action": "expected"})
	if n := len(h.list(h.viewer)); n != 0 {
		t.Errorf("expected left %d exclusions", n)
	}
	// Under a covering range, un-ignoring is refused with the reason, and the
	// refusal changes nothing: the device's own Ignore stays.
	h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "ignored": true})
	h.create(h.operator, map[string]any{"target": "192.0.2.0/24", "reach": "no-alert", "reason": "lab"})
	code, msg := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "ignored": false, "display_name": "x"})
	if code != http.StatusConflict || !strings.Contains(msg, "192.0.2.0/24") || !strings.Contains(msg, "/api/v1/exclusions/") {
		t.Errorf("un-ignore under a range → %d %s, want 409 naming the range and the API", code, msg)
	}
	if n := len(h.list(h.viewer)); n != 2 {
		t.Errorf("a refused un-ignore left %d exclusions, want the Ignore and the range", n)
	}

	// A malformed stable id is refused, not turned into a host-name
	// exclusion that matches nothing.
	for _, bad := range []string{"mac:zz", "mac:00005e005399", "ip:zz", "ip:192.0.2"} {
		if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": bad, "ignored": true}); code != http.StatusBadRequest {
			t.Errorf("annotate %q → %d %s, want 400", bad, code, out)
		}
	}
	if n := len(h.list(h.viewer)); n != 2 {
		t.Errorf("malformed stable ids created exclusions: %d rows", n)
	}
}

// A MAC exclusion keeps a device out of Rescan even when its address binding
// has aged out (freed) by the time anyone asks.
func TestRescanRefusesAMACExcludedDeviceWithAFreedAddress(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const mac, addr = "00:00:5e:00:53:33", "192.0.2.33"
	sink := observation.NewSink("seed", h.st)
	if _, err := sink.Record(ctx, observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, addr, 95, observation.At(time.Now().AddDate(0, 0, -30))); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcile.New(h.st, nil, reconcile.DefaultParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": mac, "reach": "no-probe", "reason": "fragile"}); code != http.StatusCreated {
		t.Fatalf("create → %d", code)
	}
	code, out := h.do(h.operator, "POST", "/api/v1/host/rescan", map[string]any{"stable_id": "mac:" + mac})
	if code != http.StatusConflict {
		t.Errorf("rescan of a MAC-excluded device with a freed address → %d %s, want 409", code, out)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.rescans) != 0 {
		t.Errorf("the prober was handed %v", h.rescans)
	}
}

// Rescan honors no-probe: an excluded device is refused, and excluded
// addresses are dropped from a subnet rescan before the prober sees them.
func TestRescanHonorsNoProbe(t *testing.T) {
	h := newExclusionHarness(t)
	h.create(h.operator, map[string]any{"target": exMACa, "reach": "no-probe", "reason": "honeypot"})
	code, out := h.do(h.operator, "POST", "/api/v1/host/rescan", map[string]any{"stable_id": "mac:" + exMACa})
	if code != http.StatusConflict || !strings.Contains(out, "honeypot") {
		t.Errorf("rescan of an excluded device → %d %s, want 409 with the reason", code, out)
	}
	if code, _ := h.do(h.operator, "POST", "/api/v1/host/rescan", map[string]any{"stable_id": "mac:" + exMACb}); code != 200 {
		t.Errorf("rescan of an allowed device → %d", code)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, batch := range h.rescans {
		for _, a := range batch {
			if a.String() == exIPa {
				t.Error("the excluded address reached the prober")
			}
		}
	}
	if len(h.rescans) != 1 {
		t.Errorf("rescans = %v, want only the allowed device", h.rescans)
	}
}

// The SNMP test button is a packet on the wire too.
func TestSNMPTestRefusesExcludedAddress(t *testing.T) {
	h := newExclusionHarness(t)
	h.create(h.operator, map[string]any{"target": exIPa, "reach": "no-probe"})
	_, out := h.do(testToken, "POST", "/api/v1/test/snmp", map[string]any{"ip": exIPa, "community": "public"})
	if !strings.Contains(out, "excluded") {
		t.Errorf("SNMP test against an excluded address: %s", out)
	}
}

// Before the controller's honeypot list has been read, the SNMP test sends
// nothing: the address could be a honeypot that is not excluded yet.
func TestSNMPTestWaitsForTheHoneypotSync(t *testing.T) {
	h := newExclusionHarness(t)
	h.notReady.Store(true)
	_, out := h.do(testToken, "POST", "/api/v1/test/snmp", map[string]any{"ip": exIPb, "community": "public"})
	if !strings.Contains(out, "honeypot list") {
		t.Errorf("SNMP test before the first honeypot sync: %s", out)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
