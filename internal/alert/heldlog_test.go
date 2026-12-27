package alert

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/breed007/Tessera/internal/entity"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// take returns what was logged since the last call and clears it.
func (l *lockedBuf) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.b.String()
	l.b.Reset()
	return s
}

// The hold is logged when it starts, when its held set changes and when it ends,
// not on every evaluation while it lasts.
func TestOfflineHeldLogsOnChangeOnly(t *testing.T) {
	ctx := context.Background()
	hosts := []entity.Host{
		{ID: 1, StableID: "mac:00-00-5e-00-53-01", DisplayName: "one", IsExpected: true},
		{ID: 2, StableID: "mac:00-00-5e-00-53-02", DisplayName: "two", IsExpected: true},
	}
	addrs := func(s1, s2 entity.AddressState) []entity.Address {
		return []entity.Address{
			{IP: "192.0.2.1", HostID: id(1), State: s1},
			{IP: "192.0.2.2", HostID: id(2), State: s2},
		}
	}
	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{Hosts: hosts, Addresses: addrs(entity.StateActive, entity.StateActive)}}
	var buf lockedBuf
	e := New(fs, Config{Enabled: false}, slog.New(slog.NewTextHandler(&buf, nil)))
	holding := true
	e.SetAbsenceHold(func(context.Context, entity.Snapshot, entity.Host) bool { return holding })

	run := func() string {
		t.Helper()
		if err := e.Process(ctx); err != nil {
			t.Fatal(err)
		}
		return buf.take()
	}
	count := func(s, sub string) int { return strings.Count(s, sub) }

	run() // baseline
	if out := run(); count(out, "offline held") != 0 || count(out, "hold ended") != 0 {
		t.Fatalf("nothing held yet, got %q", out)
	}

	fs.snap.Addresses = addrs(entity.StateStale, entity.StateActive)
	if out := run(); count(out, "offline held") != 1 || !strings.Contains(out, "hosts=1") {
		t.Fatalf("hold start not logged once with hosts=1: %q", out)
	}
	for i := 0; i < 3; i++ {
		if out := run(); count(out, "offline held") != 0 {
			t.Fatalf("unchanged hold logged again on run %d: %q", i, out)
		}
	}

	// One held device returns and the other becomes held in the same run:
	// the count stays at 1 but the hold is a different one.
	fs.snap.Addresses = addrs(entity.StateActive, entity.StateStale)
	if out := run(); count(out, "offline held") != 1 || !strings.Contains(out, "hosts=1") {
		t.Fatalf("swapped held device not logged: %q", out)
	}
	if out := run(); count(out, "offline held") != 0 {
		t.Fatalf("unchanged swapped hold logged again: %q", out)
	}

	fs.snap.Addresses = addrs(entity.StateStale, entity.StateStale)
	if out := run(); count(out, "offline held") != 1 || !strings.Contains(out, "hosts=2") {
		t.Fatalf("hold growth not logged with hosts=2: %q", out)
	}
	if out := run(); count(out, "offline held") != 0 {
		t.Fatalf("unchanged hold logged again: %q", out)
	}

	holding = false
	if out := run(); count(out, "offline hold ended") != 1 || !strings.Contains(out, "still_offline=2") {
		t.Fatalf("hold end not logged once with still_offline=2: %q", out)
	}
	if out := run(); count(out, "offline held") != 0 || count(out, "hold ended") != 0 {
		t.Fatalf("logged after the hold ended: %q", out)
	}
}
