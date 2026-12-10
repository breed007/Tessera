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

var suspect = []decoy.Suspicion{{Target: "198.51.100.9", Reason: "Possible decoy"}}

func TestSuggestionWaitsForApproval(t *testing.T) {
	ctx, st, now := context.Background(), openStore(t), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if n, err := decoy.Propose(ctx, st, suspect, false, now); err != nil || n != 1 {
		t.Fatalf("Propose = %d, %v", n, err)
	}
	got := suggestions(t, st)
	if len(got) != 1 || !got[0].Pending() || got[0].InEffect(now) || got[0].Reach != entity.ReachNoProbe {
		t.Fatalf("want one pending no-probe suggestion, got %+v", got)
	}
}

func TestAutoExcludeApprovesAtOnce(t *testing.T) {
	ctx, st, now := context.Background(), openStore(t), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := decoy.Propose(ctx, st, suspect, true, now); err != nil {
		t.Fatal(err)
	}
	got := suggestions(t, st)
	if len(got) != 1 || !got[0].InEffect(now) || got[0].ApprovedBy != decoy.AutoApprover {
		t.Fatalf("want one approved suggestion marked as automatic, got %+v", got)
	}
}

// Deleting a suggestion declines it: the next reconcile must not file it again.
func TestDeclinedSuggestionIsNotProposedAgain(t *testing.T) {
	ctx, st, now := context.Background(), openStore(t), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := decoy.Propose(ctx, st, suspect, false, now); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteExclusion(ctx, suggestions(t, st)[0].ID); err != nil {
		t.Fatal(err)
	}
	if n, err := decoy.Propose(ctx, st, suspect, false, now); err != nil || n != 0 {
		t.Fatalf("a declined suggestion was filed again: %d, %v", n, err)
	}
}

// An address that already has an exclusion of any origin needs no suggestion.
func TestExistingExclusionIsLeftAlone(t *testing.T) {
	ctx, st, now := context.Background(), openStore(t), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := st.AddExclusion(ctx, entity.Exclusion{Target: "198.51.100.9", Kind: entity.TargetIP,
		Reach: entity.ReachNoAlert, Origin: entity.OriginOperator, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if n, err := decoy.Propose(ctx, st, suspect, false, now); err != nil || n != 0 {
		t.Fatalf("a suggestion was filed over an operator's exclusion: %d, %v", n, err)
	}
}
