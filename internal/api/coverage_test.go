package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/coverage"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// GET /api/v1/coverage lists every rule, the banner rule a host matched as
// fired, and the rest as never fired.
func TestCoverageEndpoint(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "cov.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	sink := observation.NewSink("active", st)
	for _, o := range []struct {
		styp       observation.SubjectType
		subj, attr string
		val        string
	}{
		{observation.SubjectMAC, "02:00:00:00:e6:11", string(observation.AttrIPBinding), "192.0.2.71"},
		{observation.SubjectIPv4, "192.0.2.71", string(observation.AttrOpenPort), "tcp/80"},
		{observation.SubjectIPv4, "192.0.2.71", string(observation.AttrServiceBanner), "tcp/80|Mikrotik HttpProxy"},
	} {
		if _, err := sink.Record(ctx, observation.SourceActiveTCP, o.styp, o.subj, observation.Attribute(o.attr), o.val, 80); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := reconcile.New(st, nil, reconcile.Params{}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}

	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: account.NewManager(st),
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st,
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/coverage", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/coverage → %d", resp.StatusCode)
	}
	var rep coverage.Report
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Rules) != len(reconcile.Rules()) {
		t.Fatalf("%d rules listed, want %d", len(rep.Rules), len(reconcile.Rules()))
	}
	for _, r := range rep.Rules {
		want := r.ID == "banner:routeros"
		if r.Fired != want {
			t.Errorf("%s fired = %v, want %v", r.ID, r.Fired, want)
		}
	}
	if rep.CannotSee == nil || rep.Collectors == nil {
		t.Error("cannot_see and collectors must be arrays, not null")
	}
}
