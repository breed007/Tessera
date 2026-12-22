package coverage

import (
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/health"
	"github.com/breed007/Tessera/internal/reconcile"
)

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestUnprivilegedMap(t *testing.T) {
	cases := map[string]bool{
		"         0          0 4294967295\n": false, // the initial namespace
		"         0     100000      65536\n": true,  // an unprivileged container
		"":                                   false,
	}
	for m, want := range cases {
		if got := unprivilegedMap(m); got != want {
			t.Errorf("uid_map %q: unprivileged = %v, want %v", m, got, want)
		}
	}
}

// Every rule and identity probe is listed; those with no firing are listed as
// never fired.
func TestBuildListsNeverFired(t *testing.T) {
	last := now.Add(-time.Hour)
	rep := Build(now, []entity.Firing{
		{Kind: reconcile.CoverageRule, ID: "banner:openwrt", Hosts: 2, Decided: 1, LastFired: &last},
		{Kind: reconcile.CoverageIdentity, ID: "sshfp", Hosts: 3, Decided: 1, LastFired: &last},
	}, nil, Visibility{CaptureBuilt: true, SensorEnabled: true})
	if len(rep.Rules) != len(reconcile.Rules()) || len(rep.IdentityProbes) != len(reconcile.IdentityProbes()) {
		t.Fatalf("listed %d rules and %d probes, want every one", len(rep.Rules), len(rep.IdentityProbes))
	}
	fired := 0
	for _, r := range rep.Rules {
		if r.Fired {
			fired++
			if r.ID != "banner:openwrt" || r.Hosts != 2 || r.Decided != 1 || r.LastFired == nil {
				t.Errorf("fired rule = %+v", r)
			}
		} else if r.LastFired != nil || r.Hosts != 0 {
			t.Errorf("never-fired rule carries counts: %+v", r)
		}
	}
	if fired != 1 {
		t.Errorf("%d rules fired, want 1", fired)
	}
	for _, p := range rep.IdentityProbes {
		if (p.Kind == "sshfp") != p.Fired {
			t.Errorf("probe %s fired = %v", p.Kind, p.Fired)
		}
	}
	if len(rep.CannotSee) != 0 {
		t.Errorf("cannot_see = %+v, want none for a full-reach install", rep.CannotSee)
	}
}

func TestCannotSee(t *testing.T) {
	hp := entity.Exclusion{Target: "192.0.2.9", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginController}
	lab := entity.Exclusion{Target: "192.0.2.128/25", Kind: entity.TargetCIDR, Reach: entity.ReachNoProbe, Origin: entity.OriginOperator, Reason: "Lab gear."}
	quiet := entity.Exclusion{Target: "192.0.2.0/28", Kind: entity.TargetCIDR, Reach: entity.ReachNoAlert, Origin: entity.OriginOperator}
	v := Visibility{
		Unprivileged:  true,
		ProberEnabled: true,
		ICMPMode:      "unavailable",
		Skipped:       []string{"fd00::/64 (IPv6 sweep unsupported)"},
		Statuses: []collector.Status{
			{Name: "unifi", State: "error", Err: "dial tcp: connection refused"},
			{Name: "proxmox:2", State: "ok"},
			{Name: "fingerbank", State: "error"},
		},
		Exclusions: []entity.Exclusion{hp, lab, quiet},
	}
	cols := []health.Collector{{Name: "unifi", State: health.StateCollapsed, Reason: "Reported 3 devices against a usual 50."}}
	rep := Build(now, nil, cols, v)
	ids := map[string]int{}
	for _, b := range rep.CannotSee {
		ids[b.ID]++
		if b.Reason == "" || !strings.HasSuffix(b.Reason, ".") {
			t.Errorf("%s: reason %q is not a sentence", b.ID, b.Reason)
		}
	}
	want := map[string]int{
		BlindUnprivileged: 1, BlindCaptureOff: 1, BlindICMPUnavailable: 1, BlindScopeSkipped: 1,
		BlindController: 1, BlindCollapsed: 1, BlindExcluded: 2,
	}
	for id, n := range want {
		if ids[id] != n {
			t.Errorf("%s listed %d times, want %d (all: %+v)", id, ids[id], n, rep.CannotSee)
		}
	}
	if len(ids) != len(want) {
		t.Errorf("unexpected entries: %v", ids)
	}
	if rep.ICMPMode != "unavailable" {
		t.Errorf("icmp_mode = %q", rep.ICMPMode)
	}
}

// A controller whose honeypot list cannot be read is listed with when it
// began and how many controller exclusions are being kept; none is listed
// without the warning.
func TestHoneypotListUnread(t *testing.T) {
	since := now.Add(-3 * time.Hour)
	xs := []entity.Exclusion{
		{Target: "192.0.2.77", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginController},
		{Target: "192.0.2.78", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginController},
		{Target: "192.0.2.79", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginOperator},
	}
	find := func(rep Report) *Blind {
		for i, b := range rep.CannotSee {
			if b.ID == BlindHoneypotUnread {
				return &rep.CannotSee[i]
			}
		}
		return nil
	}
	ok := collector.Status{Name: "unifi", State: "ok"}
	if b := find(Build(now, nil, nil, Visibility{CaptureBuilt: true, SensorEnabled: true, Statuses: []collector.Status{ok}, Exclusions: xs})); b != nil {
		t.Fatalf("listed without a warning: %+v", b)
	}
	ok.Warning = &collector.Warning{ID: collector.WarnHoneypotUnread, Since: since, Detail: "neither list was readable"}
	b := find(Build(now, nil, nil, Visibility{CaptureBuilt: true, SensorEnabled: true, Statuses: []collector.Status{ok}, Exclusions: xs}))
	if b == nil {
		t.Fatal("an unreadable honeypot list is not listed")
	}
	for _, want := range []string{"UniFi controller's honeypot list has not been readable since " + since.Format(time.RFC3339),
		"keeping the 2 honeypot exclusions it last read", "not excluded until the list can be read again"} {
		if !strings.Contains(b.Reason, want) {
			t.Errorf("reason %q lacks %q", b.Reason, want)
		}
	}
	if b.Subject != "unifi" || b.Detail != "neither list was readable" || b.Since == nil || !b.Since.Equal(since) {
		t.Errorf("entry = %+v", b)
	}
	if r := HoneypotUnread("unifi", since, "", 0).Reason; !strings.Contains(r, "no honeypot exclusions from it to keep") {
		t.Errorf("with nothing kept: %q", r)
	}
	if r := HoneypotUnread("unifi", since, "", -1).Reason; !strings.Contains(r, "Any honeypot exclusions Tessera last read from it stay in place") || strings.ContainsAny(r[strings.Index(r, "Z.")+2:], "0123456789") {
		t.Errorf("with no count to state: %q", r)
	}
	if r := HoneypotUnread("unifi", since, "", 1).Reason; !strings.Contains(r, "keeping the 1 honeypot exclusion it") {
		t.Errorf("with one kept: %q", r)
	}
	// The count travels as a field for the sources screen's top sentence,
	// and is absent when none is stated, so it never reads as zero.
	if k := HoneypotUnread("unifi", since, "", 0).Kept; k == nil || *k != 0 {
		t.Errorf("kept with none = %v, want 0", k)
	}
	if k := HoneypotUnread("unifi", since, "", -1).Kept; k != nil {
		t.Errorf("kept with no count = %d, want absent", *k)
	}
}
