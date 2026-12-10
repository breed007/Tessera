package api

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// A host keyed on its own identifier (2.0 E4) can be annotated and ignored
// like any other: the annotation is recorded against the key, and the ignore
// targets its address, as the provisional ip: key did before.
func TestIdentifierKeyedHostAnnotations(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const ip = "198.51.100.7"
	id := observation.SSHFingerprintID([]byte("api test host key"))
	sink := observation.NewSink("seed", h.st)
	at := time.Now().Add(-30 * time.Second)
	for _, o := range []struct {
		src  observation.Source
		attr observation.Attribute
		v    string
	}{
		{observation.SourceActiveICMP, observation.AttrLiveness, "up"},
		{observation.SourceActiveSSH, observation.AttrDeviceID, id},
	} {
		if _, err := sink.Record(ctx, o.src, observation.SubjectIPv4, ip, o.attr, o.v, 80, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}

	if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "display_name": "build runner"}); code != 200 {
		t.Fatalf("annotate → %d %s", code, out)
	}
	code, out := h.do(testToken, "GET", "/api/v1/host?id="+url.QueryEscape(id), nil)
	if code != 200 {
		t.Fatalf("host by id → %d %s", code, out)
	}
	var detail HostDetail
	_ = json.Unmarshal([]byte(out), &detail)
	if detail.Host.StableID != id || detail.Host.DisplayName != "build runner" {
		t.Fatalf("host = %q %q, want the identifier key and the annotation", detail.Host.StableID, detail.Host.DisplayName)
	}

	if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "ignored": true}); code != 200 {
		t.Fatalf("ignore → %d %s", code, out)
	}
	got := h.list(h.viewer)
	if len(got) != 1 || got[0].Target != ip {
		t.Fatalf("exclusions = %+v, want one on the host's address", got)
	}
	if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "ignored": false}); code != 200 {
		t.Fatalf("un-ignore → %d %s", code, out)
	}
	if n := len(h.list(h.viewer)); n != 0 {
		t.Errorf("un-ignore left %d exclusions", n)
	}

	// A malformed identifier is refused rather than recorded.
	if code, _ := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": "udn:junk", "notes": "x"}); code != 400 {
		t.Errorf("malformed identifier → %d, want 400", code)
	}
}
