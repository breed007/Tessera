package reconcile

import (
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// A kind the operator set long ago does not decay: the host keeps the
// confidence it was set with, not 0 (2.0 B2). A source's kind still decays.
func TestOperatorKindKeepsItsConfidence(t *testing.T) {
	const mac = "00:00:5e:00:53:b2"
	l := newIDLog(t)
	t0 := testT0
	l.rec(t0, observation.SourceManual, observation.SubjectMAC, mac, observation.AttrDeviceClass, "camera", 100)
	l.rec(t0.Add(60*24*time.Hour), observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, "192.0.2.44", 95)
	h := findHost(l.rebuild().Hosts, "mac:"+mac)
	if h == nil || h.DeviceClass != "camera" || h.Confidence != 100 {
		t.Errorf("host = %+v, want the operator's kind at confidence 100", h)
	}
}
