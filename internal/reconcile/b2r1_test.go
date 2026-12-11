package reconcile

import (
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// A device that returns to its old address (ordinary DHCP) does not take what
// was recorded there while another device held it, but keeps what was said
// about it during its own earlier tenure (2.0 B2).
func TestReturningHolderDoesNotTakeTheInterimHoldersFacts(t *testing.T) {
	const ip, macA, macB = "192.0.2.88", "00:00:5e:00:53:c1", "00:00:5e:00:53:c2"
	l := newIDLog(t)
	t0 := testT0
	l.bind(t0, macA, ip)
	l.rec(t0, observation.SourceActiveMDNS, observation.SubjectIPv4, ip, observation.AttrModel, "Bench Model 3", 80)
	l.bind(t0.Add(time.Hour), macB, ip)
	l.bind(t0.Add(time.Hour+15*time.Minute), macB, ip)
	l.rec(t0.Add(time.Hour), observation.SourceActiveRDNS, observation.SubjectIPv4, ip, observation.AttrHostname, "interim-holder", 90)
	l.rec(t0.Add(time.Hour+15*time.Minute), observation.SourceActiveSNMP, observation.SubjectIPv4, ip, observation.AttrOSGuess, "InterimOS", 90)
	l.bind(t0.Add(3*time.Hour), macA, ip)
	snap := l.rebuild()
	a := findHost(snap.Hosts, "mac:"+macA)
	if a == nil {
		t.Fatalf("hosts = %v, want mac:%s", hostKeys(snap), macA)
	}
	if a.DisplayName == "interim-holder" || a.OSGuess == "InterimOS" {
		t.Errorf("returning holder took the interim holder's facts: name %q, os %q", a.DisplayName, a.OSGuess)
	}
	if a.Model != "Bench Model 3" {
		t.Errorf("model = %q, want the one from its own earlier tenure", a.Model)
	}
}

// A device known only by its identifier leaves; a MAC device takes its
// address. The newcomer does not inherit the identifier device's name, and
// the address records when the other device held it (2.0 B2).
func TestMACNewcomerDoesNotTakeAnIdentifierHoldersFacts(t *testing.T) {
	const ip, mac = "192.0.2.66", "00:00:5e:00:53:c3"
	l := newIDLog(t)
	t0 := testT0
	for i := 0; i < 3; i++ {
		at := t0.Add(time.Duration(i) * sweep)
		l.seen(at, ip, udnA)
		l.rec(at, observation.SourceActiveRDNS, observation.SubjectIPv4, ip, observation.AttrHostname, "earlier-device", 90)
	}
	l.bind(t0.Add(5*time.Hour), mac, ip)
	snap := l.rebuild()
	h := findHost(snap.Hosts, "mac:"+mac)
	if h == nil {
		t.Fatalf("hosts = %v, want mac:%s", hostKeys(snap), mac)
	}
	if h.DisplayName == "earlier-device" {
		t.Errorf("newcomer took the identifier device's name")
	}
	for _, a := range snap.Addresses {
		if a.IP == ip && len(a.Foreign) == 0 {
			t.Errorf("address %s records no earlier holder", ip)
		}
	}
}
