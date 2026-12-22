package collector

import (
	"context"
	"errors"
	"testing"
	"time"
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
	h.SetWarning(context.Background(), WarnHoneypotUnread, "first")
	since := h.Status().Warning.Since
	h.Success("polled")
	h.SetWarning(context.Background(), WarnHoneypotUnread, "second")
	h.Failure(errors.New("dial tcp: connection refused"))
	st := h.Status()
	if st.Warning == nil || st.Warning.ID != WarnHoneypotUnread || st.Warning.Detail != "second" || !st.Warning.Since.Equal(since) {
		t.Fatalf("warning after cycles = %+v, want the first time and the latest detail", st.Warning)
	}
	st.Warning.Detail = "changed by a caller"
	if h.Status().Warning.Detail != "second" {
		t.Error("Status shares its warning with the caller")
	}
	h.ClearWarning(context.Background())
	h.Success("polled")
	if w := h.Status().Warning; w != nil {
		t.Errorf("warning after clear = %+v", w)
	}
}

// memSettings is a settings table in memory, counting writes.
type memSettings struct {
	rows   map[string]string
	writes int
}

func (m *memSettings) SettingGet(_ context.Context, k string) (string, bool, error) {
	v, ok := m.rows[k]
	return v, ok, nil
}

func (m *memSettings) SettingSet(_ context.Context, k, v string, _ bool) error {
	m.rows[k] = v
	m.writes++
	return nil
}

// A warning's start survives a restart while the problem continues, and a
// clear removes it, so the next problem starts afresh. Polls that change
// nothing write nothing.
func TestHealthWarningSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	st := &memSettings{rows: map[string]string{}}
	start := func() *Health {
		h := NewHealth("unifi", "")
		h.PersistWarnings(st)
		return h
	}
	h := start()
	if err := h.SetWarning(ctx, WarnHoneypotUnread, "unreadable"); err != nil {
		t.Fatal(err)
	}
	since := h.Status().Warning.Since
	_ = h.SetWarning(ctx, WarnHoneypotUnread, "unreadable")
	if st.writes != 1 {
		t.Errorf("writes = %d, want 1: a continuing warning wrote again", st.writes)
	}

	time.Sleep(5 * time.Millisecond)
	h = start() // a restart
	if err := h.SetWarning(ctx, WarnHoneypotUnread, "still unreadable"); err != nil {
		t.Fatal(err)
	}
	if got := h.Status().Warning.Since; !got.Equal(since) {
		t.Errorf("since after a restart = %v, want %v", got, since)
	}

	h = start() // a restart, then the list reads again
	if err := h.ClearWarning(ctx); err != nil {
		t.Fatal(err)
	}
	if st.rows[warningKey("unifi")] != "" {
		t.Errorf("stored warning after clear = %q", st.rows[warningKey("unifi")])
	}
	writes := st.writes
	_ = h.ClearWarning(ctx)
	if st.writes != writes {
		t.Error("a second clear with nothing set wrote again")
	}

	time.Sleep(5 * time.Millisecond)
	h = start()
	_ = h.SetWarning(ctx, WarnHoneypotUnread, "unreadable again")
	if got := h.Status().Warning.Since; !got.After(since) {
		t.Errorf("a new problem kept the old start: %v", got)
	}
}
