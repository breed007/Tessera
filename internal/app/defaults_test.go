package app

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/breed007/Tessera/internal/collector/unifi"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

type nopAudit struct{}

func (nopAudit) Audit(context.Context, string, string, string) error { return nil }

// 2.0 default (plan-2.0 §5): a controller-declared honeypot is excluded from
// probing with nothing to turn on and nothing to approve. A configured
// controller always gates the first sweep on the honeypot read, and every
// declared address, enabled there or not, is blocked as soon as it is synced,
// with the decoy auto-approval setting left at its default (off).
func TestControllerHoneypotsAreExcludedByDefault(t *testing.T) {
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	excl := exclusion.New(st, quiet)
	if err := excl.Load(ctx); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	if cfg.ActiveProbe.AutoExcludeSuspectedDecoys {
		t.Fatal("auto_exclude_suspected_decoys defaults to on; this test pins the honeypot default without it")
	}
	cfg.UniFi.Enabled = true
	cfg.UniFi.BaseURL = "https://192.0.2.1" // never contacted: nothing is started
	_, gate, err := buildCollectors(cfg, st, excl, nopAudit{}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if gate == nil {
		t.Error("a configured controller does not gate the first sweep on its honeypot read")
	}

	on, off := netip.MustParseAddr("192.0.2.77"), netip.MustParseAddr("192.0.2.78")
	sync := honeypotSync{excl: excl, st: controllerStore{ExclusionStore: st, auditor: nopAudit{}}}
	if err := sync.SyncHoneypots(ctx, []unifi.Honeypot{{Addr: on, Enabled: true}, {Addr: off, Enabled: false}}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{on, off} {
		if !excl.Blocked(a) {
			t.Errorf("declared honeypot %s is not excluded from probing", a)
		}
	}
}
