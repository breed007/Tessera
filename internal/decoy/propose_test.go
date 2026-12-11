package decoy_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/decoy"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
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
	return proposeLift(t, st, sus, auto, nil, now)
}

func proposeLift(t *testing.T, st *sqlite.Store, sus []decoy.Suspicion, auto bool, lift decoy.Lift, now time.Time) decoy.Result {
	t.Helper()
	res, err := decoy.Propose(context.Background(), st, sus, auto, lift, now)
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

// An automatic exclusion is approved at once and never expires: time alone
// would resume probing a real decoy. Only non-probe evidence of a device at
// the address, newer than the exclusion, lifts it (2.0 B1).
func TestAutoExcludeLiftsOnlyOnNonProbeEvidence(t *testing.T) {
	st := openStore(t)
	propose(t, st, suspect, true, day1)
	got := suggestions(t, st)
	if len(got) != 1 || !got[0].InEffect(day1) || got[0].ApprovedBy != decoy.AutoApprover || got[0].ExpiresAt != nil {
		t.Fatalf("want one approved, non-expiring suggestion marked as automatic, got %+v", got)
	}
	target := suspect[0].Target

	// A year on, with the host no longer a suspect (excluded, so unprobed),
	// it stays.
	later := day1.AddDate(1, 0, 0)
	if res := propose(t, st, nil, true, later); res.Changed() || len(suggestions(t, st)) != 1 || !suggestions(t, st)[0].InEffect(later) {
		t.Fatalf("the clock lifted an automatic exclusion: %+v, rows %+v", res, suggestions(t, st))
	}
	// A lease seen before the exclusion was made says nothing about now.
	if res := proposeLift(t, st, nil, true, decoy.Lift{target: day1.Add(-time.Hour)}, later); res.Lifted != 0 {
		t.Fatalf("an old lease lifted it: %+v", res)
	}
	// A lease or a controller client after it was made does.
	res := proposeLift(t, st, nil, true, decoy.Lift{target: later.Add(-time.Minute)}, later)
	if res.Lifted != 1 || len(suggestions(t, st)) != 0 {
		t.Fatalf("lift: %+v, rows %+v", res, suggestions(t, st))
	}
}

// An automatic exclusion an older build wrote with an expiry is rewritten
// without one, even when the expiry has already passed.
func TestOldAutoExclusionLosesItsExpiry(t *testing.T) {
	ctx, st := context.Background(), openStore(t)
	made := day1.Add(-20 * 24 * time.Hour)
	expires := made.Add(14 * 24 * time.Hour)
	id, err := st.AddExclusion(ctx, entity.Exclusion{
		Target: "198.51.100.9", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginSuggested,
		CreatedAt: made, CreatedBy: decoy.Actor, ApprovedAt: &made, ApprovedBy: decoy.AutoApprover, ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res := propose(t, st, nil, true, day1); res.Rewritten != 1 {
		t.Fatalf("Propose = %+v", res)
	}
	got := suggestions(t, st)
	if len(got) != 1 || got[0].ID != id || got[0].ExpiresAt != nil || !got[0].InEffect(day1) || !got[0].CreatedAt.Equal(made) {
		t.Fatalf("rows = %+v, want the same row (#%d), in effect, with no expiry and its original creation time", got, id)
	}
}

// Only a lease, or a binding from a source that sends no probe, is evidence.
func TestLiftEvidenceIgnoresProbes(t *testing.T) {
	at := day1.Add(time.Hour)
	obs := []observation.Observation{
		{Source: observation.SourceActiveARP, SubjectType: observation.SubjectMAC, Subject: "00:00:5e:00:53:01", Attribute: observation.AttrIPBinding, Value: "198.51.100.9", ObservedAt: at},
		{Source: observation.SourceActiveICMP, SubjectType: observation.SubjectIPv4, Subject: "198.51.100.9", Attribute: observation.AttrLiveness, Value: "up", ObservedAt: at},
		{Source: observation.SourceUniFi, SubjectType: observation.SubjectIPv4, Subject: "198.51.100.9", Attribute: observation.AttrDeviceClass, Value: "decoy", ObservedAt: at},
		{Source: observation.SourceUniFi, SubjectType: observation.SubjectMAC, Subject: "00:00:5e:00:53:02", Attribute: observation.AttrIPBinding, Value: "198.51.100.10", ObservedAt: at},
		{Source: observation.SourceDHCPLeases, SubjectType: observation.SubjectIPv4, Subject: "198.51.100.11", Attribute: observation.AttrDHCPLease, Value: "dynamic", ObservedAt: at},
	}
	got := decoy.LiftEvidence(obs)
	if len(got) != 2 || !got["198.51.100.10"].Equal(at) || !got["198.51.100.11"].Equal(at) {
		t.Errorf("lift = %v, want only the controller binding and the lease", got)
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
