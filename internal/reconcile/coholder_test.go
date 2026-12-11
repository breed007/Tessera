package reconcile

import (
	"fmt"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// A handover inside the co-sighting window is not sharing: the newcomer
// binds minutes after the old holder's last binding, and when the old holder
// returns the next day it does not take the newcomer's name (2.0 B2
// follow-up).
func TestQuickHandoverThenReturnIsNotSharing(t *testing.T) {
	const ip, macA, macB = "192.0.2.78", "00:00:5e:00:53:d3", "00:00:5e:00:53:d4"
	l := newIDLog(t)
	for i := 0; i < 8; i++ {
		l.bind(testT0.Add(time.Duration(i)*sweep), macA, ip)
	}
	handover := testT0.Add(7 * sweep)
	for i := 0; i < 24; i++ {
		at := handover.Add(5*time.Minute + time.Duration(i)*sweep)
		l.bind(at, macB, ip)
		l.rec(at.Add(time.Second), observation.SourceActiveRDNS, observation.SubjectIPv4, ip, observation.AttrHostname, "interim-device", 80)
	}
	for i := 0; i < 8; i++ {
		l.bind(handover.Add(24*time.Hour+time.Duration(i)*sweep), macA, ip)
	}
	if h := findHost(l.rebuild().Hosts, "mac:"+macA); h == nil || h.DisplayName == "interim-device" {
		t.Errorf("returning holder = %+v, want it without the interim device's name", h)
	}
}

// Two MACs that answer for one address together (a MAC-translating
// extender, a shared VRRP or CARP address) are co-holders, not successive
// holders: what is recorded against the address stays on the host it is
// keyed to, and an open port is never lost (2.0 B2 follow-up).
func TestCoHoldersKeepTheAddressFacts(t *testing.T) {
	const ip, macA, macB = "192.0.2.77", "00:00:5e:00:53:d1", "00:00:5e:00:53:d2"
	for _, every := range []int{1, 4, 96} {
		t.Run(fmt.Sprintf("second MAC every %d sweeps", every), func(t *testing.T) {
			l := newIDLog(t)
			for i := 0; i < 192; i++ { // two days
				at := testT0.Add(time.Duration(i) * sweep)
				l.bind(at, macA, ip)
				if i%every == 0 {
					l.bind(at.Add(2*time.Second), macB, ip)
				}
				l.rec(at.Add(5*time.Second), observation.SourceActiveRDNS, observation.SubjectIPv4, ip, observation.AttrHostname, "shared-store", 80)
				l.rec(at.Add(6*time.Second), observation.SourceActiveTCP, observation.SubjectIPv4, ip, observation.AttrOpenPort, "tcp/445", 80)
				l.rec(at.Add(7*time.Second), observation.SourceActiveSNMP, observation.SubjectIPv4, ip, observation.AttrOSGuess, "Linux", 85)
			}
			snap := l.rebuild()
			named, ports := 0, 0
			for _, h := range snap.Hosts {
				if h.DisplayName == "shared-store" && h.OSGuess == "Linux" {
					named++
				}
			}
			for _, s := range snap.Services {
				if s.HostID != nil && s.Port == 445 {
					ports++
				}
			}
			if named != 1 || ports != 1 {
				t.Errorf("%d hosts with the name and OS and %d with port 445, want 1 and 1", named, ports)
			}
		})
	}
}
