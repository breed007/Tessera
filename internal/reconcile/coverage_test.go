package reconcile

import (
	"context"
	"os"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// Every rule id inference.go can vote with is in the catalog, and the catalog
// names nothing inference.go cannot vote with. A rule missing from the catalog
// would never show in coverage, not even as never fired.
func TestRuleCatalogMatchesInference(t *testing.T) {
	src, err := os.ReadFile("inference.go")
	if err != nil {
		t.Fatal(err)
	}
	inSource := map[string]bool{}
	for _, m := range regexp.MustCompile(`"((?:port|os|vendor|hostname|apple|dhcp|banner|tcp):[a-z0-9-]+)"`).FindAllStringSubmatch(string(src), -1) {
		inSource[m[1]] = true
	}
	inCatalog := map[string]bool{}
	for _, r := range Rules() {
		if inCatalog[r.ID] {
			t.Errorf("catalog lists %s twice", r.ID)
		}
		inCatalog[r.ID] = true
	}
	for id := range inSource {
		if !inCatalog[id] {
			t.Errorf("inference.go votes with %s, which the coverage catalog does not list", id)
		}
	}
	for id := range inCatalog {
		if !inSource[id] {
			t.Errorf("catalog lists %s, which inference.go never votes with", id)
		}
	}
}

// coverageOf returns the stored firing for kind/id, or nil if it never fired.
func coverageOf(t *testing.T, st store.Store, kind, id string) *entity.Firing {
	t.Helper()
	all, err := st.ListCoverage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i := range all {
		if all[i].Kind == kind && all[i].ID == id {
			return &all[i]
		}
	}
	return nil
}

// seedBanners writes one host per F2 banner rule, each answering HTTP with a
// Server header that names its software. The IIS host is also classified by
// the controller, so inference does not decide it; its rule still fired.
func seedBanners(t *testing.T, st store.Store, at time.Time) {
	t.Helper()
	ctx := context.Background()
	sink := observation.NewSink("active", st)
	rec := func(src observation.Source, styp observation.SubjectType, subj string, a observation.Attribute, v string, c int) {
		t.Helper()
		if _, err := sink.Record(ctx, src, styp, subj, a, v, c, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	hosts := []struct{ mac, ip, banner string }{
		{"02:00:00:00:e6:01", "192.0.2.61", "Microsoft-IIS/10.0"},
		{"02:00:00:00:e6:02", "192.0.2.62", "uhttpd (OpenWrt)"},
		{"02:00:00:00:e6:03", "192.0.2.63", "Mikrotik HttpProxy"},
		{"02:00:00:00:e6:04", "192.0.2.64", "CUPS/2.3 (Darwin 23.6.0; arm64) IPP/2.1"},
	}
	for _, h := range hosts {
		rec(observation.SourceActiveARP, observation.SubjectMAC, h.mac, observation.AttrIPBinding, h.ip, 96)
		rec(observation.SourceActiveTCP, observation.SubjectIPv4, h.ip, observation.AttrOpenPort, "tcp/80", 85)
		rec(observation.SourceActiveTCP, observation.SubjectIPv4, h.ip, observation.AttrServiceBanner, "tcp/80|"+h.banner, 75)
	}
	rec(observation.SourceUniFi, observation.SubjectMAC, "02:00:00:00:e6:01", observation.AttrDeviceClass, "computer", 85)
	rec(observation.SourceUniFi, observation.SubjectMAC, "02:00:00:00:e6:01", observation.AttrOSGuess, "Windows", 85)
	rec(observation.SourceActiveSSH, observation.SubjectIPv4, "192.0.2.62", observation.AttrDeviceID,
		observation.SSHFingerprintID([]byte("synthetic host key")), 90)
}

// The F2 verify for E6: on a network with a matching host, each of the four
// banner rules shows as fired, with when; a rule nothing matched does not.
func TestBannerRulesShowAsFired(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	seedBanners(t, st, testT0)
	if _, err := New(st, nil, testParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"banner:microsoft", "banner:openwrt", "banner:routeros", "banner:darwin"} {
		f := coverageOf(t, st, CoverageRule, id)
		if f == nil || f.Hosts != 1 || f.LastFired == nil || !f.LastFired.Equal(testT0) {
			t.Errorf("%s: coverage %+v, want fired on 1 host, last at %s", id, f, testT0)
		}
	}
	// The controller classified the IIS host, so the rule matched but decided
	// nothing; the OpenWrt rule decided its host's class and OS.
	if f := coverageOf(t, st, CoverageRule, "banner:microsoft"); f != nil && f.Decided != 0 {
		t.Errorf("banner:microsoft decided %d hosts, want 0 (the controller classified it)", f.Decided)
	}
	if f := coverageOf(t, st, CoverageRule, "banner:openwrt"); f == nil || f.Decided != 1 {
		t.Errorf("banner:openwrt = %+v, want decided on 1 host", f)
	}
	if f := coverageOf(t, st, CoverageRule, "dhcp:roku"); f != nil {
		t.Errorf("dhcp:roku has a coverage row %+v, want none (never fired)", f)
	}
	if f := coverageOf(t, st, CoverageIdentity, observation.IDKindSSH); f == nil || f.Hosts != 1 {
		t.Errorf("sshfp probe coverage = %+v, want 1 identifier", f)
	}
	if f := coverageOf(t, st, CoverageIdentity, observation.IDKindUDN); f != nil {
		t.Errorf("udn probe has a coverage row %+v, want none (never fired)", f)
	}
}

// Counts come from the log, so compaction and a second rebuild (a restart)
// leave them unchanged; a forgotten host takes its count with it but not the
// time the rule last fired; and a replay, which is what `tessera diff` runs,
// writes nothing.
func TestCoverageSurvivesCompactionRestartAndForget(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	seedBanners(t, st, testT0)
	// A repeated sighting a minute later, so compaction has rows to remove.
	seedBanners(t, st, testT0.Add(30*time.Second))
	seedBanners(t, st, testT0.Add(45*time.Second))

	if _, err := New(st, nil, testParams()).Replay(ctx); err != nil {
		t.Fatal(err)
	}
	if all, _ := st.ListCoverage(ctx); len(all) != 0 {
		t.Fatalf("replay wrote %d coverage rows, want none", len(all))
	}

	if _, err := New(st, nil, testParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	before, _ := st.ListCoverage(ctx)
	if n, err := st.CompactLog(ctx); err != nil || n == 0 {
		t.Fatalf("compaction removed %d rows (err %v), want some", n, err)
	}
	if _, err := New(st, nil, testParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := st.ListCoverage(ctx)
	if !slices.EqualFunc(before, after, func(a, b entity.Firing) bool {
		return a.Kind == b.Kind && a.ID == b.ID && a.Hosts == b.Hosts && a.Decided == b.Decided &&
			a.LastFired.Equal(*b.LastFired)
	}) {
		t.Fatalf("coverage changed across compaction and restart:\nbefore %+v\nafter  %+v", before, after)
	}

	// Forget the Darwin host: its rule fires on nothing now, and still says
	// when it last fired.
	if _, err := st.ForgetSubjects(ctx, "mac:02:00:00:00:e6:04", []string{"02:00:00:00:e6:04", "192.0.2.64"}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(st, nil, testParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	f := coverageOf(t, st, CoverageRule, "banner:darwin")
	if f == nil || f.Hosts != 0 || f.LastFired == nil || !f.LastFired.Equal(testT0.Add(45*time.Second)) {
		t.Errorf("banner:darwin after forget = %+v, want 0 hosts, last fired kept", f)
	}
}

// Running inference on hosts that are already classified, for coverage, must
// not change any classification.
func TestCoverageLeavesClassificationsAlone(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	seedBanners(t, st, testT0)
	snap, err := New(st, nil, testParams()).Replay(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range snap.Hosts {
		if h.StableID == "mac:02:00:00:00:e6:01" {
			if h.DeviceClassBy != string(observation.SourceUniFi) || len(h.DeviceClassRules) != 0 ||
				h.OSGuessBy != string(observation.SourceUniFi) || len(h.OSGuessRules) != 0 {
				t.Errorf("controller-classified host changed: %+v", h)
			}
		}
	}
}
