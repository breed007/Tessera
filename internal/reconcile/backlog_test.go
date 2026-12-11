package reconcile

import (
	"context"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// Tests for the 2.0 B1 follow-ups to E3-E6. Addresses are RFC 5737, MACs are
// from the RFC 7042 documentation range, and every name is invented.

type b1Log struct {
	t    *testing.T
	st   store.Store
	sink *observation.Sink
	at   time.Time
}

func newB1Log(t *testing.T) *b1Log {
	st := newStore(t)
	return &b1Log{t: t, st: st, sink: observation.NewSink("test", st), at: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
}

func (l *b1Log) rec(src observation.Source, sty observation.SubjectType, subj string, attr observation.Attribute, v string, conf int) {
	l.t.Helper()
	if _, err := l.sink.Record(context.Background(), src, sty, subj, attr, v, conf, observation.At(l.at)); err != nil {
		l.t.Fatal(err)
	}
}

// replay folds the log at now, which defaults to a minute after the last row.
func (l *b1Log) replay(now time.Time) entity.Snapshot {
	l.t.Helper()
	if now.IsZero() {
		now = l.at.Add(time.Minute)
	}
	snap, err := New(l.st, nil, Params{Now: func() time.Time { return now }}).Replay(context.Background())
	if err != nil {
		l.t.Fatal(err)
	}
	return snap
}

// lockdownd answers on Macs, watches and TVs as well as phones. A port-only
// "mobile device" gives way when a stronger source states an OS that runs on
// another kind of device; with no other class to take its place, inference
// derives one from that OS.
func TestPortOnlyClassGivesWayToStatedOS(t *testing.T) {
	cases := []struct {
		ip, os, want string
	}{
		{"192.0.2.40", "macOS", "computer"},
		{"192.0.2.41", "watchOS", "wearable"},
		{"192.0.2.42", "tvOS", "media / TV device"},
		{"192.0.2.43", "iOS", "mobile device"}, // agrees: nothing changes
	}
	l := newB1Log(t)
	for _, c := range cases {
		l.rec(observation.SourceActiveTCP, observation.SubjectIPv4, c.ip, observation.AttrOpenPort, "tcp/62078", 90)
		l.rec(observation.SourceActiveTCP, observation.SubjectIPv4, c.ip, observation.AttrDeviceClass, "mobile device", observation.PortOnlyCap)
		l.rec(observation.SourceActiveTCP, observation.SubjectIPv4, c.ip, observation.AttrOSGuess, "iOS", observation.PortOnlyCap)
		l.rec(observation.SourceActiveMedia, observation.SubjectIPv4, c.ip, observation.AttrOSGuess, c.os, 76)
	}
	snap := l.replay(time.Time{})
	for _, c := range cases {
		h := findHost(snap.Hosts, "ip:"+c.ip)
		if h == nil {
			t.Fatalf("no host for %s", c.ip)
		}
		if h.DeviceClass != c.want {
			t.Errorf("%s with %s: class %q (by %s), want %q", c.ip, c.os, h.DeviceClass, h.DeviceClassBy, c.want)
		}
	}
}

// When the port-only class gives way, a near-zero observation is no better a
// fallback than inference: below the conflict floor it is passed over.
func TestPortOnlyFallbackSkipsNearZeroClass(t *testing.T) {
	l := newB1Log(t)
	const ip = "192.0.2.45"
	l.rec(observation.SourceActiveTCP, observation.SubjectIPv4, ip, observation.AttrOpenPort, "tcp/62078", 90)
	l.rec(observation.SourceActiveTCP, observation.SubjectIPv4, ip, observation.AttrDeviceClass, "mobile device", observation.PortOnlyCap)
	l.rec(observation.SourceActiveMDNS, observation.SubjectIPv4, ip, observation.AttrDeviceClass, "printer", 3)
	l.rec(observation.SourceActiveMedia, observation.SubjectIPv4, ip, observation.AttrOSGuess, "macOS", 76)
	h := findHost(l.replay(time.Time{}).Hosts, "ip:"+ip)
	if h == nil || h.DeviceClass != "computer" {
		t.Fatalf("host = %+v, want inference's computer, not the confidence-3 printer", h)
	}
}

// A class from any source stronger than a port is untouched by the stated OS.
func TestStatedOSDoesNotOverruleARealClass(t *testing.T) {
	l := newB1Log(t)
	const ip = "192.0.2.44"
	l.rec(observation.SourceActiveTCP, observation.SubjectIPv4, ip, observation.AttrDeviceClass, "mobile device", observation.PortOnlyCap)
	l.rec(observation.SourceActiveMDNS, observation.SubjectIPv4, ip, observation.AttrDeviceClass, "server", 70)
	l.rec(observation.SourceActiveMedia, observation.SubjectIPv4, ip, observation.AttrOSGuess, "macOS", 76)
	h := findHost(l.replay(time.Time{}).Hosts, "ip:"+ip)
	if h == nil || h.DeviceClass != "server" {
		t.Fatalf("host = %+v, want the stated class kept", h)
	}
}

// A device built around a radio module carries the module maker's OUI. When
// its model names a company the registry gives for another device here, that
// company is shown as the vendor; otherwise the module maker stays.
func TestModuleDeviceShowsItsMaker(t *testing.T) {
	l := newB1Log(t)
	const (
		other   = "00:00:5e:00:53:01" // the maker's own OUI
		other2  = "00:00:5e:00:53:02"
		plug    = "00:00:5e:00:53:03" // module inside, full maker name in the model
		bulb    = "00:00:5e:00:53:04" // module inside, brand only in the model
		unknown = "00:00:5e:00:53:05" // module inside, model names nobody known
	)
	vendor := func(mac, v string) {
		l.rec(observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrOUIVendor, v, 90)
	}
	model := func(mac, v string) {
		l.rec(observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrModel, v, 70)
	}
	vendor(other, "Example Labs, Inc.")
	vendor(other2, "Sample Technologies Co., Ltd.")
	vendor(plug, "Espressif Inc.")
	model(plug, "Example Labs Smart Plug Mini")
	vendor(bulb, "Espressif Inc.")
	model(bulb, "Sample Bulb A19")
	vendor(unknown, "Espressif Inc.")
	model(unknown, "Widget Sensor")
	snap := l.replay(time.Time{})
	got := map[string]string{}
	for _, i := range snap.Interfaces {
		got[i.MAC] = i.OUIVendor
	}
	want := map[string]string{
		other: "Example Labs", other2: "Sample Technologies",
		plug: "Example Labs", bulb: "Sample Technologies", unknown: "Espressif",
	}
	for mac, w := range want {
		if got[mac] != w {
			t.Errorf("%s vendor = %q, want %q", mac, got[mac], w)
		}
	}
}

// A specific model from a source that reports about once a week must hold
// against a vaguer one reported every hour, not flip back and forth as it
// decays between reports. A one-off stale report still does not lock in
// (TestStaleLongerModelDoesNotLockIn).
func TestWeeklyModelSettles(t *testing.T) {
	l := newB1Log(t)
	const mac = "00:00:5e:00:53:10"
	t0 := l.at
	week := 7 * 24 * time.Hour
	for _, at := range []time.Time{t0, t0.Add(week)} {
		l.at = at
		l.rec(observation.SourceFingerbank, observation.SubjectMAC, mac, observation.AttrModel, "Widget 4K (3rd generation)", 30)
	}
	// Hourly vague reports up to just before the next weekly one.
	end := t0.Add(2*week - time.Hour)
	for at := t0; at.Before(end); at = at.Add(time.Hour) {
		l.at = at
		l.rec(observation.SourceActiveMDNS, observation.SubjectMAC, mac, observation.AttrModel, "Widget 4K", 50)
	}
	for _, now := range []time.Time{t0.Add(week + 24*time.Hour), end} {
		h := findHost(l.replay(now).Hosts, "mac:"+mac)
		if h == nil || h.Model != "Widget 4K (3rd generation)" {
			t.Errorf("at %s model = %v, want the specific value held", now.Sub(t0), h)
		}
	}
}

// Control and format characters in an upstream model string are removed
// before the value is folded, so it never reaches a list or an export.
func TestModelControlCharactersAreCleaned(t *testing.T) {
	l := newB1Log(t)
	const a, b = "00:00:5e:00:53:20", "00:00:5e:00:53:21"
	l.rec(observation.SourceUniFi, observation.SubjectMAC, a, observation.AttrModel, "Widget\x00 4K\r\n‮(rev 2)\t", 70)
	l.rec(observation.SourceUniFi, observation.SubjectMAC, b, observation.AttrModel, "\x1b​\n", 70)
	snap := l.replay(time.Time{})
	if h := findHost(snap.Hosts, "mac:"+a); h == nil || h.Model != "Widget 4K (rev 2)" {
		t.Errorf("model = %+v, want %q", h, "Widget 4K (rev 2)")
	}
	if h := findHost(snap.Hosts, "mac:"+b); h == nil || h.Model != "" {
		t.Errorf("a model of only control characters became %+v, want none", h)
	}
}

// A conflict carries the confidence behind each side, as reported, so the
// address map can tell a guess from a statement.
func TestConflictCarriesConfidence(t *testing.T) {
	l := newB1Log(t)
	const mac = "00:00:5e:00:53:30"
	l.rec(observation.SourceActiveNTLM, observation.SubjectMAC, mac, observation.AttrOSGuess, "Windows", 86)
	l.rec(observation.SourcePassiveMDNS, observation.SubjectMAC, mac, observation.AttrOSGuess, "macOS", 50)
	snap := l.replay(time.Time{})
	var c *entity.Conflict
	for i := range snap.Conflicts {
		if snap.Conflicts[i].Attribute == string(observation.AttrOSGuess) {
			c = &snap.Conflicts[i]
		}
	}
	if c == nil || c.ConfA != 86 || c.ConfB != 50 {
		t.Fatalf("conflict = %+v, want confidences 86 and 50", c)
	}
}

// With only the open port logged (no class verdict), inference itself must
// not call the device a phone against its stated OS.
func TestInferredPortClassGivesWayToStatedOS(t *testing.T) {
	res := inferIdentity(inferInput{openPorts: []int{62078}, vendor: "Apple", statedOS: "macOS 15.1"})
	if res.deviceClass != "computer" {
		t.Errorf("class %q from %v, want computer", res.deviceClass, res.deviceRules)
	}
	res = inferIdentity(inferInput{openPorts: []int{62078}, vendor: "Apple"})
	if res.deviceClass != "mobile device" {
		t.Errorf("with no stated OS the port still votes; got %q", res.deviceClass)
	}
	if got := impliedClass("macOS / iOS"); got != "" {
		t.Errorf("a combined guess implies %q, want nothing", got)
	}
}
