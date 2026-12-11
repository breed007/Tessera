package reconcile

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// auditPortRules reports every way open ports alone reach the confident band
// under rules: each rule on its own, and every port in the table open at
// once (the most a port scan could ever show).
func auditPortRules(rules []portRule) []string {
	var problems []string
	check := func(label string, open []int) {
		has := func(ps ...int) bool {
			for _, p := range ps {
				if slices.Contains(open, p) {
					return true
				}
			}
			return false
		}
		dev, os := voter{}, voter{}
		votePorts(dev, os, rules, has, "")
		if c, conf, _ := dev.winner(); conf >= observation.ConfidentBand {
			problems = append(problems, fmt.Sprintf("%s: device class %q at %d from open ports alone", label, c, conf))
		}
		if c, conf, _ := os.winner(); conf >= observation.ConfidentBand {
			problems = append(problems, fmt.Sprintf("%s: OS %q at %d from open ports alone", label, c, conf))
		}
	}
	var all []int
	for _, r := range rules {
		open := append(append([]int(nil), r.ports...), r.alsoNeeds...)
		check(r.name, open)
		all = append(all, open...)
	}
	check("every port open", all)
	return problems
}

// Ports are evidence, not identity (2.0 E3): no rule in the inference port
// table, alone or with every other one, reaches the confident band.
func TestPortOnlyRulesStayBelowTheBand(t *testing.T) {
	for _, p := range auditPortRules(portRules) {
		t.Error(p)
	}
}

// The full inference path agrees: a host with every table port open and no
// other signal is not classified confidently.
func TestInferenceFromPortsAloneIsNotConfident(t *testing.T) {
	var all []int
	for _, r := range portRules {
		all = append(all, r.ports...)
		all = append(all, r.alsoNeeds...)
	}
	res := inferIdentity(inferInput{openPorts: all})
	if res.deviceConf >= observation.ConfidentBand || res.osConf >= observation.ConfidentBand {
		t.Errorf("open ports alone: class %q at %d, OS %q at %d", res.deviceClass, res.deviceConf, res.osGuess, res.osConf)
	}
}

// A port-only verdict an older build logged above the cap folds at the cap,
// so the change reaches existing databases on the next reconcile. A banner
// verdict from the same source is untouched.
func TestLoggedPortOnlyVerdictIsCappedAtTheFold(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	sink := observation.NewSink("fixture", st)
	rec := func(subject string, attr observation.Attribute, value string, conf int) {
		if _, err := sink.Record(ctx, observation.SourceActiveTCP, observation.SubjectIPv4, subject, attr, value, conf, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	rec("192.0.2.30", observation.AttrDeviceClass, "mobile device", 72) // lockdownd, as 2.0 E2 logged it
	rec("192.0.2.30", observation.AttrOSGuess, "iOS", 72)
	rec("192.0.2.31", observation.AttrOSGuess, "Debian Linux", 80) // stated in an SSH banner
	if _, err := New(st, nil, Params{Now: func() time.Time { return at.Add(time.Minute) }}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, h := range snap.Hosts {
		got[h.StableID] = h.Confidence
	}
	if c := got["ip:192.0.2.30"]; c > observation.PortOnlyCap || c == 0 {
		t.Errorf("lockdownd verdict folded at %d, want at most %d", c, observation.PortOnlyCap)
	}
	if c := got["ip:192.0.2.31"]; c < observation.ConfidentBand {
		t.Errorf("a banner-backed verdict was capped too: %d", c)
	}
}

// The audit catches a planted violation. Port votes are one category, so the
// only way a port rule can reach the band is through the confidence mapping;
// this plants a mapping that trusts a single heavy vote and checks the audit
// notices.
func TestPortAuditCatchesAPlantedRule(t *testing.T) {
	planted := append(slices.Clone(portRules), portRule{name: "port:planted", ports: []int{2222}, class: "server", classWeight: 9, os: "Linux", osWeight: 9})
	if p := auditPortRules(planted); len(p) != 0 {
		t.Fatalf("a heavy port rule already reaches the band: %v", p)
	}
	prev := voteConfidence
	voteConfidence = func(categories, weight int) int {
		if weight >= 9 {
			return 90
		}
		return prev(categories, weight)
	}
	defer func() { voteConfidence = prev }()
	if p := auditPortRules(planted); len(p) == 0 {
		t.Error("a port-only rule reached the confident band and the audit did not notice")
	}
}
