package reconcile

import (
	"reflect"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// With the identifier unseen, the address keeps answering and its name changes
// only in form: a domain added or dropped, a second source naming it, an mDNS
// conflict suffix. None of these is another device, so the host is not split
// (2.0 B2). A name no source gave during the claim still ends it.
func TestNameFormChangesDoNotEndTheClaim(t *testing.T) {
	type nm struct {
		src  observation.Source
		name string
	}
	for _, tc := range []struct {
		label         string
		during, after []nm
		want          []string
	}{
		{"case and trailing dot", []nm{{observation.SourceActiveRDNS, "NAS.lan."}}, []nm{{observation.SourceActiveRDNS, "nas.lan"}}, []string{udnA}},
		{"mdns conflict rename", []nm{{observation.SourceActiveMDNS, "printer"}}, []nm{{observation.SourceActiveMDNS, "printer-2"}}, []string{udnA}},
		{"fqdn from a new source", []nm{{observation.SourceActiveRDNS, "nas.lan"}}, []nm{{observation.SourceActiveRDNS, "nas.lan"}, {observation.SourceDNS, "nas.home.arpa"}}, []string{udnA}},
		{"short name from another source", []nm{{observation.SourceActiveRDNS, "nas.lan"}}, []nm{{observation.SourceActiveMDNS, "nas"}}, []string{udnA}},
		{"name another source gave during", []nm{{observation.SourceActiveRDNS, "nas.lan"}, {observation.SourceActiveMDNS, "bench-box"}}, []nm{{observation.SourceActiveRDNS, "bench-box.lan"}}, []string{udnA}},
		{"a different name", []nm{{observation.SourceActiveRDNS, "bench-tv.lan"}}, []nm{{observation.SourceActiveRDNS, "newcomer-printer.lan"}}, []string{"ip:192.0.2.10"}},
		// A sibling is another device: the "-N" is ignored only when the
		// name without it was seen during the claim.
		{"sibling node", []nm{{observation.SourceActiveRDNS, "node-1.lan"}}, []nm{{observation.SourceActiveRDNS, "node-2.lan"}}, []string{"ip:192.0.2.10"}},
		{"sibling camera", []nm{{observation.SourceActiveRDNS, "camera-01.lan"}}, []nm{{observation.SourceActiveRDNS, "camera-02.lan"}}, []string{"ip:192.0.2.10"}},
	} {
		l := newIDLog(t)
		t0 := testT0
		for i := 0; i < 3; i++ {
			at := t0.Add(time.Duration(i) * sweep)
			l.seen(at, "192.0.2.10", udnA)
			for _, n := range tc.during {
				l.rec(at, n.src, observation.SubjectIPv4, "192.0.2.10", observation.AttrHostname, n.name, 80)
			}
		}
		for h := 1; h <= 72; h++ {
			at := t0.Add(time.Duration(h) * time.Hour)
			l.seen(at, "192.0.2.10")
			for k, n := range tc.after {
				l.rec(at.Add(time.Duration(k)*time.Minute), n.src, observation.SubjectIPv4, "192.0.2.10", observation.AttrHostname, n.name, 80)
			}
		}
		if got := hostKeys(l.rebuild()); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: hosts = %v, want %v", tc.label, got, tc.want)
		}
	}
}

func TestSameName(t *testing.T) {
	during := map[string]bool{"nas": true, "printer": true, "node-1": true}
	for name, want := range map[string]bool{
		"nas.lan": true, "nas.home.arpa.": true, "printer-2": true, "printer-12.local": true,
		"node-1": true, "node-2": false, "pixel-8": false, "-2": false,
	} {
		if got := sameName(during, name); got != want {
			t.Errorf("sameName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A fact recorded against an address describes whoever held it then. The next
// device at the address does not inherit the previous holder's name, OS or
// note (2.0 B2), but keeps what was said about it once it held the address,
// including a fact recorded in the same pass just before its binding.
func TestAddressFactsStayWithTheirHolder(t *testing.T) {
	const ip, macOld, macNew = "192.0.2.40", "00:00:5e:00:53:a1", "00:00:5e:00:53:a2"
	l := newIDLog(t)
	t0 := testT0
	l.bind(t0, macOld, ip)
	l.rec(t0, observation.SourceActiveRDNS, observation.SubjectIPv4, ip, observation.AttrHostname, "old-holder", 80)
	l.rec(t0, observation.SourceActiveSNMP, observation.SubjectIPv4, ip, observation.AttrOSGuess, "OldOS", 85)
	l.rec(t0.Add(time.Minute), observation.SourceManual, observation.SubjectIPv4, ip, observation.AttrNotes, "old holder's note", 100)
	later := t0.Add(6 * time.Hour)
	l.rec(later.Add(-time.Minute), observation.SourceActiveMDNS, observation.SubjectIPv4, ip, observation.AttrModel, "Bench Model 7", 80)
	l.bind(later, macNew, ip)
	snap := l.rebuild()
	h := findHost(snap.Hosts, "mac:"+macNew)
	if h == nil {
		t.Fatalf("hosts = %v, want mac:%s", hostKeys(snap), macNew)
	}
	if h.DisplayName == "old-holder" || h.OSGuess == "OldOS" || h.Notes != "" {
		t.Errorf("new holder took the old one's facts: name %q, os %q, notes %q", h.DisplayName, h.OSGuess, h.Notes)
	}
	if h.Model != "Bench Model 7" {
		t.Errorf("model = %q, want the one recorded in the pass that bound it", h.Model)
	}
}

// The co-sighting allowance is refused when the previous holder was bound
// inside the window: a fact between the two bindings may be the old device's.
func TestAddressFactsInsideAHandover(t *testing.T) {
	const ip, macOld, macNew = "192.0.2.41", "00:00:5e:00:53:a3", "00:00:5e:00:53:a4"
	l := newIDLog(t)
	t0 := testT0
	l.bind(t0, macOld, ip)
	l.rec(t0.Add(30*time.Second), observation.SourceActiveRDNS, observation.SubjectIPv4, ip, observation.AttrHostname, "old-holder", 80)
	l.bind(t0.Add(time.Minute), macNew, ip)
	h := findHost(l.rebuild().Hosts, "mac:"+macNew)
	if h == nil || h.DisplayName == "old-holder" {
		t.Errorf("new holder = %+v, want no name from before its binding", h)
	}
}

// A stated class whose confidence has decayed to 0 keeps that figure: the
// OS stated since does not lend the class its own (2.0 B2).
func TestDecayedClassKeepsItsOwnConfidence(t *testing.T) {
	const mac = "00:00:5e:00:53:b1"
	l := newIDLog(t)
	t0 := testT0
	l.rec(t0, observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrDeviceClass, "camera", 80)
	l.rec(t0.Add(40*24*time.Hour), observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrOSGuess, "Linux", 90)
	h := findHost(l.rebuild().Hosts, "mac:"+mac)
	if h == nil || h.DeviceClass != "camera" || h.OSGuess != "Linux" {
		t.Fatalf("host = %+v, want the stated class and OS", h)
	}
	if h.Confidence != 0 {
		t.Errorf("confidence = %d, want the class's own 0, not the OS's", h.Confidence)
	}
}

// A device first seen by address that later gains a MAC keeps its history:
// no other MAC held the address, so nothing on it belongs to anyone else.
func TestAddressFactsKeptWhenTheFirstMACArrives(t *testing.T) {
	const ip, mac = "192.0.2.42", "00:00:5e:00:53:a5"
	l := newIDLog(t)
	t0 := testT0
	l.rec(t0, observation.SourceActiveRDNS, observation.SubjectIPv4, ip, observation.AttrHostname, "bench-nas", 80)
	l.rec(t0.Add(time.Minute), observation.SourceManual, observation.SubjectIPv4, ip, observation.AttrNotes, "rack 2", 100)
	l.bind(t0.Add(48*time.Hour), mac, ip)
	h := findHost(l.rebuild().Hosts, "mac:"+mac)
	if h == nil || h.DisplayName != "bench-nas" || h.Notes != "rack 2" {
		t.Errorf("host = %+v, want the name and note from before the MAC", h)
	}
}
