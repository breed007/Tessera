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
