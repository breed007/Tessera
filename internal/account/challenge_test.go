package account

import (
	"testing"
	"time"
)

// A full table of pending sign-ins drops the oldest to make room, never
// all of them: a flood of password steps cannot end everyone's sign-in.
func TestChallengeTableEvictsOldest(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	m := &Manager{now: func() time.Time { return now }}
	first := m.newChallenge(1, StepCode, false)
	now = now.Add(time.Second)
	for i := range maxChallenges {
		now = now.Add(time.Millisecond)
		m.newChallenge(int64(100+i), StepCode, false)
	}
	if n := len(m.ts.challenges); n > maxChallenges {
		t.Errorf("table grew to %d", n)
	}
	if _, ok := m.ChallengeUser(first); ok {
		t.Error("the oldest pending sign-in was kept")
	}
	last := m.newChallenge(9, StepCode, false)
	if _, ok := m.ChallengeUser(last); !ok {
		t.Error("the newest pending sign-in was dropped")
	}
	if len(m.ts.challenges) < maxChallenges-1 {
		t.Errorf("a full table was emptied: %d left", len(m.ts.challenges))
	}
}
