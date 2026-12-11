package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// clearRig is an empty log behind the API, with a recorder for what the
// collectors would have seen. Synthetic data only: RFC 7042 documentation
// MACs, RFC 5737 addresses and made-up names.
type clearRig struct {
	t        *testing.T
	ts       *httptest.Server
	accounts *account.Manager
	sink     *observation.Sink
	t0       time.Time
}

func newClearRig(t *testing.T) *clearRig {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "clear.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rig := &clearRig{t: t, sink: observation.NewSink("seed", st), t0: time.Date(2026, 8, 14, 9, 0, 0, 0, time.UTC)}
	recon := reconcile.New(st, nil, reconcile.Params{Now: func() time.Time { return rig.t0.Add(4 * time.Hour) }})
	cipher, _ := secret.New(secret.GenerateKey())
	rig.accounts = account.NewManager(st)
	srv := New(Options{
		ListenAddr:      "127.0.0.1:0",
		Token:           testToken,
		Accounts:        rig.accounts,
		Settings:        settings.New(st, cipher),
		EffectiveConfig: config.Default(),
		Store:           st,
		Reconcile:       func(ctx context.Context) error { _, e := recon.Rebuild(ctx); return e },
	})
	rig.ts = httptest.NewServer(srv.routes())
	t.Cleanup(rig.ts.Close)
	return rig
}

func (r *clearRig) rec(after time.Duration, src observation.Source, sty observation.SubjectType, subj string, a observation.Attribute, v string, conf int) {
	r.t.Helper()
	if _, err := r.sink.Record(context.Background(), src, sty, subj, a, v, conf, observation.At(r.t0.Add(after))); err != nil {
		r.t.Fatal(err)
	}
}

// annotate posts to the annotate endpoint and returns the decoded reply.
func (r *clearRig) annotate(body map[string]any) map[string]any {
	r.t.Helper()
	resp := authPost(r.t, r.ts.URL+"/api/v1/host/annotate", body)
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		r.t.Fatalf("annotate %v -> %d", body, resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		r.t.Fatal(err)
	}
	return out
}

func (r *clearRig) post(path string, body map[string]any) {
	r.t.Helper()
	resp := authPost(r.t, r.ts.URL+path, body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		r.t.Fatalf("POST %s %v -> %d", path, body, resp.StatusCode)
	}
}

func (r *clearRig) claims(id string) []Claim {
	r.t.Helper()
	return getJSON[HostDetail](r.t, r.ts.URL+"/api/v1/host?id="+url.QueryEscape(id)).Claims
}

func (r *clearRig) refresh() {
	r.t.Helper()
	// A notes edit is the cheapest request that reconciles.
	r.annotate(map[string]any{"stable_id": "ip:192.0.2.250", "notes": "refresh"})
}

func clearedCount(t *testing.T, reply map[string]any) int {
	t.Helper()
	n, ok := reply["cleared"].(float64)
	if !ok {
		t.Fatalf("reply %v has no cleared count", reply)
	}
	return int(n)
}

// A correction made while the device was known only by its address follows
// it to its MAC, so clearing on the MAC host has to find it there.
func TestClearFindsAnswersSetOnAnEarlierAddress(t *testing.T) {
	r := newClearRig(t)
	const ip, mac = "192.0.2.77", "00:00:5e:00:53:77"
	r.rec(0, observation.SourceActiveICMP, observation.SubjectIPv4, ip, observation.AttrLiveness, "up", 90)
	r.refresh()
	r.annotate(map[string]any{"stable_id": "ip:" + ip, "device_class": "printer", "model": "Desk Model 7"})
	r.rec(time.Hour, observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip, 95)
	r.refresh()

	id := "mac:" + mac
	if k := claimByKind(t, r.claims(id), claimKind); k.By != "manual" {
		t.Fatalf("before the clear: kind by %q, want the earlier correction to follow the MAC", k.By)
	}
	if n := clearedCount(t, r.annotate(map[string]any{"stable_id": id, "clear": []string{"device_class", "model"}})); n != 2 {
		t.Errorf("cleared %d rows, want 2", n)
	}
	got := r.claims(id)
	for _, kind := range []string{claimKind, claimModel} {
		for _, c := range got {
			if c.Kind == kind && c.By == "manual" {
				t.Errorf("%s still set by the operator after the clear: %+v", kind, c)
			}
		}
	}
	entries, err := r.accounts.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	want := id + " cleared device_class,model (2 rows deleted)"
	found := false
	for _, e := range entries {
		if e.Action == "host.annotate" && e.Detail == want {
			found = true
		}
		if strings.Contains(e.Detail, "Desk Model") {
			t.Errorf("audit row carries a cleared value: %q", e.Detail)
		}
	}
	if !found {
		t.Errorf("no audit row %q in %+v", want, entries)
	}

	// Nothing left of the operator's: the reply says so with a zero.
	if n := clearedCount(t, r.annotate(map[string]any{"stable_id": id, "clear": []string{"model"}})); n != 0 {
		t.Errorf("second clear removed %d rows, want 0", n)
	}
}

// A correction made on a host that was later merged into another is cleared
// from the primary.
func TestClearFindsAnswersSetOnAMergedHost(t *testing.T) {
	r := newClearRig(t)
	const primaryMAC, primaryIP, secondaryIP = "00:00:5e:00:53:88", "192.0.2.88", "192.0.2.99"
	r.rec(0, observation.SourcePassiveARP, observation.SubjectMAC, primaryMAC, observation.AttrIPBinding, primaryIP, 95)
	r.rec(0, observation.SourceUniFi, observation.SubjectMAC, primaryMAC, observation.AttrDeviceClass, "switch", 80)
	r.rec(0, observation.SourceActiveICMP, observation.SubjectIPv4, secondaryIP, observation.AttrLiveness, "up", 90)
	r.refresh()
	r.annotate(map[string]any{"stable_id": "ip:" + secondaryIP, "device_class": "router"})
	primary := "mac:" + primaryMAC
	r.post("/api/host/merge", map[string]any{"primary": primary, "secondary": "ip:" + secondaryIP})

	if k := claimByKind(t, r.claims(primary), claimKind); k.By != "manual" {
		t.Fatalf("after the merge: kind by %q, want the secondary's correction", k.By)
	}
	if n := clearedCount(t, r.annotate(map[string]any{"stable_id": primary, "clear": []string{"device_class"}})); n != 1 {
		t.Errorf("cleared %d rows, want 1", n)
	}
	if k := claimByKind(t, r.claims(primary), claimKind); k.By == "manual" || k.Value != "switch" {
		t.Errorf("kind after the clear = %q by %q, want the source's switch back", k.Value, k.By)
	}
}

// A correction made on the key a device published before it gained a MAC is
// cleared from the MAC host, and so is a settled OS disagreement.
func TestClearFindsAnswersSetOnAFormerIdentifier(t *testing.T) {
	r := newClearRig(t)
	const mac, ip = "00:00:5e:00:53:66", "192.0.2.66"
	const udn = "udn:00000000-0000-4000-8000-000000000066"
	seen := func(after time.Duration) {
		r.rec(after, observation.SourceActiveICMP, observation.SubjectIPv4, ip, observation.AttrLiveness, "up", 90)
		r.rec(after+time.Second, observation.SourceActiveSSDP, observation.SubjectIPv4, ip, observation.AttrDeviceID, udn, observation.ConfDeviceIDHigh)
	}
	for i := 0; i < 3; i++ {
		seen(time.Duration(i) * 15 * time.Minute)
	}
	r.refresh()
	r.annotate(map[string]any{"stable_id": udn, "model": "Hall Panel 2"})
	for i := 4; i < 7; i++ {
		at := time.Duration(i) * 15 * time.Minute
		r.rec(at, observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip, 95)
		seen(at + time.Second)
	}
	r.rec(2*time.Hour, observation.SourcePassiveDHCP, observation.SubjectMAC, mac, observation.AttrOSGuess, "Linux", 70)
	r.rec(2*time.Hour, observation.SourceFingerbank, observation.SubjectMAC, mac, observation.AttrOSGuess, "Embedded", 70)
	r.refresh()

	id := "mac:" + mac
	if m := claimByKind(t, r.claims(id), claimModel); m.By != "manual" || m.Value != "Hall Panel 2" {
		t.Fatalf("after the MAC: model %q by %q, want the correction made on %s", m.Value, m.By, udn)
	}
	if n := clearedCount(t, r.annotate(map[string]any{"stable_id": id, "clear": []string{"model"}})); n != 1 {
		t.Errorf("cleared %d rows, want 1", n)
	}
	if m := claimByKind(t, r.claims(id), claimModel); m.Value != "" || m.By != "" {
		t.Errorf("model still held after the clear: %+v", m)
	}

	r.post("/api/conflict/resolve", map[string]any{"subject": id, "attribute": "os_guess", "value": "Embedded", "source": "fingerbank"})
	if o := claimByKind(t, r.claims(id), claimOS); o.By != "manual" {
		t.Fatalf("settled OS by %q, want manual", o.By)
	}
	if n := clearedCount(t, r.annotate(map[string]any{"stable_id": id, "clear": []string{"os_guess"}})); n != 1 {
		t.Errorf("cleared %d OS rows, want 1", n)
	}
	if o := claimByKind(t, r.claims(id), claimOS); o.By == "manual" {
		t.Errorf("OS still set by the operator after the clear: %+v", o)
	}
}

// A device now on a hidden device's last-known address carries a mark from
// the hidden exclusion, and the address carries what the hidden device said
// there. A viewer's ledger shows none of it: not the mark, not the hidden
// device's MAC or reason, and no claim or source built from its rows. An
// operator still sees the rows.
func TestViewerClaimsShowNothingOfAHiddenDevice(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const reason, newcomer, oldName = "zzledgerreason", "00:00:5e:00:53:45", "zzhidden-hall-cam"
	if code, _ := h.create(h.operator, map[string]any{"target": exMACa, "reach": "hidden", "reason": reason}); code != http.StatusCreated {
		t.Fatalf("create -> %d", code)
	}
	sink := observation.NewSink("seed", h.st)
	at := time.Now().Add(-30 * time.Second)
	if _, err := sink.Record(ctx, observation.SourcePassiveDHCP, observation.SubjectIPv4, exIPa, observation.AttrHostname, oldName, 70, observation.At(at)); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Record(ctx, observation.SourcePassiveARP, observation.SubjectMAC, newcomer, observation.AttrIPBinding, exIPa, 95, observation.At(time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcile.New(h.st, nil, reconcile.Params{}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}

	path := "/api/v1/host?id=mac:" + newcomer
	code, out := h.do(h.viewer, "GET", path, nil)
	if code != 200 {
		t.Fatalf("viewer host -> %d %s", code, out)
	}
	var d HostDetail
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Claims) == 0 {
		t.Fatal("viewer got no claims at all")
	}
	if d.Host.Exclusion != nil || len(d.Host.Exclusions) > 0 {
		t.Errorf("viewer sees an exclusion mark: %+v", d.Host.Exclusions)
	}
	claims, _ := json.Marshal(d.Claims)
	for _, leak := range []string{exMACa, reason} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(leak)) {
			t.Errorf("viewer host read carries %q", leak)
		}
		if strings.Contains(strings.ToLower(string(claims)), strings.ToLower(leak)) {
			t.Errorf("viewer claims carry %q: %s", leak, claims)
		}
	}
	// The hidden device's own rows reach neither the raw record nor any
	// claim's sources. (The reconciled hostname of the address's new owner
	// is the entity layer's, the same as on the host list.)
	for _, o := range d.Observations {
		if o.Value == oldName {
			t.Errorf("viewer raw record carries the hidden device's row: %+v", o)
		}
	}
	for _, c := range d.Claims {
		for _, s := range c.Sources {
			if s.Value == oldName {
				t.Errorf("viewer %s claim lists the hidden device's answer as a source", c.Kind)
			}
		}
	}

	// The operator still sees the mark. The hidden device's row is not on the
	// newcomer's page for anyone: it was recorded while the hidden device
	// held the address, so it is that device's evidence (2.0 B2).
	_, out = h.do(h.operator, "GET", path, nil)
	if !strings.Contains(out, exMACa) {
		t.Error("the operator lost the hidden device's mark")
	}
	if strings.Contains(out, oldName) {
		t.Error("the newcomer's page lists the previous holder's row as its evidence")
	}
}

// The reconciler holds a model cleaned of stray space and control
// characters, so the source that sent it untidy is still the one that said
// it. A firmware string is held as sent.
func TestCleanedModelKeepsItsSource(t *testing.T) {
	r := newClearRig(t)
	const mac, ip = "00:00:5e:00:53:61", "192.0.2.61"
	r.rec(0, observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip, 95)
	r.rec(0, observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrModel, "Desk Hub 4 ", 90)
	r.rec(0, observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrFirmware, "1.0\x00", 90)
	r.refresh()
	for _, c := range r.claims("mac:" + mac) {
		if c.Kind != claimModel && c.Kind != claimFirmware {
			continue
		}
		if c.Value == "" || c.By != "unifi" {
			t.Errorf("%s %q held by %q, want held by the source that sent it", c.Kind, c.Value, c.By)
		}
		for _, s := range c.Sources {
			if !s.Agrees {
				t.Errorf("%s source %+v differs from the value it supplied", c.Kind, s)
			}
		}
	}
}

// An identifier two devices present names neither, and the reconciler folds
// an annotation made on it into both. Each device's ledger shows it as the
// operator's, and clearing it from either says it is cleared for both.
func TestSharedIdentifierAnnotationIsSeenAndCleared(t *testing.T) {
	r := newClearRig(t)
	const udn = "udn:00000000-0000-4000-8000-000000000031"
	const ip1, ip2, mac1, mac2 = "192.0.2.31", "192.0.2.32", "00:00:5e:00:53:31", "00:00:5e:00:53:32"
	for i := 0; i < 3; i++ {
		at := time.Duration(i) * 15 * time.Minute
		r.rec(at, observation.SourceActiveICMP, observation.SubjectIPv4, ip1, observation.AttrLiveness, "up", 90)
		r.rec(at+time.Second, observation.SourceActiveSSDP, observation.SubjectIPv4, ip1, observation.AttrDeviceID, udn, observation.ConfDeviceIDHigh)
	}
	r.refresh()
	r.annotate(map[string]any{"stable_id": udn, "model": "Shared Panel"})
	for i := 4; i < 7; i++ {
		at := time.Duration(i) * 15 * time.Minute
		r.rec(at, observation.SourcePassiveARP, observation.SubjectMAC, mac1, observation.AttrIPBinding, ip1, 95)
		r.rec(at, observation.SourcePassiveARP, observation.SubjectMAC, mac2, observation.AttrIPBinding, ip2, 95)
		r.rec(at+time.Second, observation.SourceActiveSSDP, observation.SubjectIPv4, ip1, observation.AttrDeviceID, udn, observation.ConfDeviceIDHigh)
		r.rec(at+time.Second, observation.SourceActiveSSDP, observation.SubjectIPv4, ip2, observation.AttrDeviceID, udn, observation.ConfDeviceIDHigh)
	}
	r.refresh()

	for _, mac := range []string{mac1, mac2} {
		if m := claimByKind(t, r.claims("mac:"+mac), claimModel); m.Value != "Shared Panel" || m.By != "manual" {
			t.Fatalf("mac:%s model %q by %q, want the annotation on the shared identifier, set by the operator", mac, m.Value, m.By)
		}
	}
	reply := r.annotate(map[string]any{"stable_id": "mac:" + mac1, "clear": []string{"model"}})
	if n := clearedCount(t, reply); n != 1 || reply["cleared_shared"] != true {
		t.Errorf("clear reply %v, want 1 row on a shared identifier", reply)
	}
	for _, mac := range []string{mac1, mac2} {
		if m := claimByKind(t, r.claims("mac:"+mac), claimModel); m.Value != "" {
			t.Errorf("mac:%s model still %q by %q after the clear", mac, m.Value, m.By)
		}
	}
}
