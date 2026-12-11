package api

import (
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// A host's evidence leaves out what was recorded against its address while
// another device held it, as the reconciler does: the device ledger of a
// device that returned to its old address does not list the interim holder's
// name or identifier as something said about it (2.0 B2).
func TestLedgerLeavesOutAnotherHoldersEvidence(t *testing.T) {
	r := newClearRig(t)
	const ip, macA, macB = "192.0.2.88", "00:00:5e:00:53:c1", "00:00:5e:00:53:c2"
	const udn = "udn:00000000-0000-4000-8000-0000000000c2"
	r.rec(0, observation.SourcePassiveARP, observation.SubjectMAC, macA, observation.AttrIPBinding, ip, 95)
	r.rec(time.Hour, observation.SourcePassiveARP, observation.SubjectMAC, macB, observation.AttrIPBinding, ip, 95)
	r.rec(time.Hour, observation.SourceActiveRDNS, observation.SubjectIPv4, ip, observation.AttrHostname, "interim-holder", 90)
	r.rec(time.Hour, observation.SourceActiveSSDP, observation.SubjectIPv4, ip, observation.AttrDeviceID, udn, observation.ConfDeviceIDHigh)
	r.rec(3*time.Hour, observation.SourcePassiveARP, observation.SubjectMAC, macA, observation.AttrIPBinding, ip, 95)
	r.refresh()
	for _, c := range r.claims("mac:" + macA) {
		for _, s := range c.Sources {
			if s.Value == "interim-holder" || s.Value == udn {
				t.Errorf("claim %s lists %q from %s, which the interim holder said", c.Kind, s.Value, s.Source)
			}
		}
	}
}
