package api

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// Three curation endpoints accepted a body with nothing in it, did nothing,
// and wrote an audit row saying an operator had acted. An audit log with
// blank actions in it cannot be trusted for the actions that are real.
func TestBlankCurationBodiesAreRejectedUnaudited(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "blank.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, _ := secret.New(secret.GenerateKey())
	recon := reconcile.New(st, nil, reconcile.Params{})
	accounts := account.NewManager(st)
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: accounts,
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st,
		Reconcile: func(ctx context.Context) error { _, e := recon.Rebuild(ctx); return e },
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)

	bodies := map[string][]map[string]any{
		"/api/conflict/reopen": {
			{}, {"subject": "  ", "attribute": "hostname"}, {"subject": "mac:00:00:5e:00:53:01", "attribute": " "},
		},
		"/api/security/unsuppress": {{}, {"stable_id": "   ", "proto": "tcp", "port": 23}},
		"/api/host/unmerge":        {{}, {"secondary": "  "}},
	}
	for path, cases := range bodies {
		for _, body := range cases {
			r := authPost(t, ts.URL+path, body)
			r.Body.Close()
			if r.StatusCode != 400 {
				t.Errorf("POST %s %v → %d, want 400", path, body, r.StatusCode)
			}
		}
	}
	entries, err := accounts.ListAudit(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("rejected request wrote an audit row: %s %q", e.Action, e.Detail)
	}
}
