package decoy_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/decoy"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

func openStore(t *testing.T) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "propose.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

func suggestions(t *testing.T, st *sqlite.Store) []entity.Exclusion {
	t.Helper()
	rows, err := st.ListExclusions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []entity.Exclusion
	for _, r := range rows {
		if r.Origin == entity.OriginSuggested {
			out = append(out, r)
		}
	}
	return out
}

var (
	suspect = []decoy.Suspicion{{Target: "198.51.100.9", Reason: "Possible decoy"}}
	day1    = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
)

func propose(t *testing.T, st *sqlite.Store, sus []decoy.Suspicion, auto bool, now time.Time) decoy.Result {
	t.Helper()
	res, err := decoy.Propose(context.Background(), st, sus, auto, now)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSuggestionWaitsForApproval(t *testing.T) {
	st := openStore(t)
	if res := propose(t, st, suspect, false, day1); res.Added != 1 {
		t.Fatalf("Propose = %+v", res)
	}
	got := suggestions(t, st)
	if len(got) != 1 || !got[0].Pending() || got[0].InEffect(day1) || got[0].Reach != entity.ReachNoProbe || got[0].ExpiresAt != nil {
		t.Fatalf("want one pending, non-expiring no-probe suggestion, got %+v", got)
	}
}

func TestAutoExcludeApprovesAtOnceAndExpires(t *testing.T) {
	st := openStore(t)
	propose(t, st, suspect, true, day1)
	got := suggestions(t, st)
	if len(got) != 1 || !got[0].InEffect(day1) || got[0].ApprovedBy != decoy.AutoApprover || got[0].ExpiresAt == nil {
		t.Fatalf("want one approved, expiring suggestion marked as automatic, got %+v", got)
	}

	// While it applies, the host is excluded and no longer a suspect; it
	// stays.
	propose(t, st, nil, true, day1.Add(time.Hour))
	if len(suggestions(t, st)) != 1 {
		t.Fatal("an applied automatic exclusion was removed early")
	}
	// After expiry it is removed, so probing resumes and the host is
	// re-checked on fresh evidence.
	res := propose(t, st, nil, true, day1.Add(decoy.AutoExpiry+time.Hour))
	if res.Expired != 1 || len(suggestions(t, st)) != 0 {
		t.Fatalf("expired automatic exclusion: %+v, rows %+v", res, suggestions(t, st))
	}
	// A new sweep proves it silent again: it is proposed again.
	if res := propose(t, st, suspect, true, day1.Add(decoy.AutoExpiry+2*time.Hour)); res.Added != 1 {
		t.Errorf("re-verified decoy was not excluded again: %+v", res)
	}
}

// A pending suggestion is withdrawn when its host stops looking like a decoy
// (a banner appeared), and can be proposed again if the evidence returns.
func TestPendingSuggestionIsWithdrawnWhenTheEvidenceGoes(t *testing.T) {
	st := openStore(t)
	propose(t, st, suspect, false, day1)
	if res := propose(t, st, nil, false, day1.Add(time.Hour)); res.Withdrawn != 1 || len(suggestions(t, st)) != 0 {
		t.Fatalf("withdraw: %+v, rows %+v", res, suggestions(t, st))
	}
	if res := propose(t, st, suspect, false, day1.Add(2*time.Hour)); res.Added != 1 {
		t.Errorf("a withdrawn suggestion could not be proposed again: %+v", res)
	}
}

// Deleting a suggestion declines it: the next reconcile must not file it again.
func TestDeclinedSuggestionIsNotProposedAgain(t *testing.T) {
	ctx, st := context.Background(), openStore(t)
	propose(t, st, suspect, false, day1)
	if err := st.DeleteExclusion(ctx, suggestions(t, st)[0].ID); err != nil {
		t.Fatal(err)
	}
	if res := propose(t, st, suspect, false, day1); res.Added != 0 {
		t.Fatalf("a declined suggestion was filed again: %+v", res)
	}
}

// An address that already has an exclusion of any origin needs no suggestion.
func TestExistingExclusionIsLeftAlone(t *testing.T) {
	ctx, st := context.Background(), openStore(t)
	if _, err := st.AddExclusion(ctx, entity.Exclusion{Target: "198.51.100.9", Kind: entity.TargetIP,
		Reach: entity.ReachNoAlert, Origin: entity.OriginOperator, CreatedAt: day1}); err != nil {
		t.Fatal(err)
	}
	if res := propose(t, st, suspect, false, day1); res.Added != 0 {
		t.Fatalf("a suggestion was filed over an operator's exclusion: %+v", res)
	}
}
