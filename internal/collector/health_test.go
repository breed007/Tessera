package collector

import (
	"errors"
	"testing"
)

func TestHealthTransitions(t *testing.T) {
	var r Reporter = NewHealth("unifi", "not polled yet") // also asserts Health satisfies Reporter
	h := r.(*Health)

	if st := h.Status(); st.State != "idle" || st.Name != "unifi" || st.Detail != "not polled yet" {
		t.Fatalf("initial = %+v, want idle/unifi", st)
	}

	h.Success("polled — 12 observations")
	st := h.Status()
	if st.State != "ok" || st.Detail != "polled — 12 observations" || st.LastRun.IsZero() {
		t.Errorf("after success = %+v", st)
	}
	if st.Err != "" {
		t.Errorf("success should clear err, got %q", st.Err)
	}

	h.Failure(errors.New("dial tcp: connection refused"))
	st = h.Status()
	if st.State != "error" || st.Err != "dial tcp: connection refused" {
		t.Errorf("after failure = %+v", st)
	}
	if st.Detail != "" {
		t.Errorf("failure should clear detail, got %q", st.Detail)
	}
}

// A warning outlives successful and failed cycles, keeps the time it began
// while the same problem continues, and goes when cleared.
func TestHealthWarning(t *testing.T) {
	h := NewHealth("unifi", "")
	h.SetWarning(WarnHoneypotUnread, "first")
	since := h.Status().Warning.Since
	h.Success("polled")
	h.SetWarning(WarnHoneypotUnread, "second")
	h.Failure(errors.New("dial tcp: connection refused"))
	st := h.Status()
	if st.Warning == nil || st.Warning.ID != WarnHoneypotUnread || st.Warning.Detail != "second" || !st.Warning.Since.Equal(since) {
		t.Fatalf("warning after cycles = %+v, want the first time and the latest detail", st.Warning)
	}
	st.Warning.Detail = "changed by a caller"
	if h.Status().Warning.Detail != "second" {
		t.Error("Status shares its warning with the caller")
	}
	h.ClearWarning()
	h.Success("polled")
	if w := h.Status().Warning; w != nil {
		t.Errorf("warning after clear = %+v", w)
	}
}
