package reconcile

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// Identity without a MAC (2.0 E4). Every address here is RFC 5737, every MAC
// is from the RFC 7042 documentation range, and every identifier is invented.

const sweep = 15 * time.Minute // the default cycle interval

var (
	udnA = "udn:00000000-0000-4000-8000-00000000000a"
	udnB = "udn:00000000-0000-4000-8000-00000000000b"
	keyF = observation.SSHFingerprintID([]byte("synthetic host key F"))
	keyG = observation.SSHFingerprintID([]byte("synthetic host key G"))
)

type idLog struct {
	t    *testing.T
	st   store.Store
	sink *observation.Sink
	last time.Time
}

func newIDLog(t *testing.T) *idLog {
	st := newStore(t)
	return &idLog{t: t, st: st, sink: observation.NewSink("test", st)}
}

func (l *idLog) rec(at time.Time, src observation.Source, sty observation.SubjectType, subj string, attr observation.Attribute, v string, conf int) {
	l.t.Helper()
	if _, err := l.sink.Record(context.Background(), src, sty, subj, attr, v, conf, observation.At(at)); err != nil {
		l.t.Fatalf("record %s %s=%s: %v", subj, attr, v, err)
	}
	if at.After(l.last) {
		l.last = at
	}
}

// seen records one probe pass over ip: alive, plus each identifier it presented.
func (l *idLog) seen(at time.Time, ip string, ids ...string) {
	l.t.Helper()
	l.rec(at, observation.SourceActiveICMP, observation.SubjectIPv4, ip, observation.AttrLiveness, "up", 90)
	for i, id := range ids {
		conf := observation.ConfDeviceIDMedium
		if observation.DeviceIDHigh(id) {
			conf = observation.ConfDeviceIDHigh
		}
		l.rec(at.Add(time.Duration(i+1)*time.Second), observation.SourceActiveSSH, observation.SubjectIPv4, ip, observation.AttrDeviceID, id, conf)
	}
}

func (l *idLog) bind(at time.Time, mac, ip string) {
	l.t.Helper()
	l.rec(at, observation.SourceActiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip, 96)
}

func (l *idLog) annotate(sty observation.SubjectType, subj string, attr observation.Attribute, v string) {
	l.t.Helper()
	l.rec(l.last.Add(time.Second), observation.SourceManual, sty, subj, attr, v, 100)
}

func (l *idLog) rebuild() entity.Snapshot {
	l.t.Helper()
	now := l.last.Add(time.Minute)
	snap, err := New(l.st, nil, Params{Now: func() time.Time { return now }}).Replay(context.Background())
	if err != nil {
		l.t.Fatal(err)
	}
	return snap
}

func hostKeys(snap entity.Snapshot) []string {
	var out []string
	for _, h := range snap.Hosts {
		out = append(out, h.StableID)
	}
	return out
}

func addrsOf(snap entity.Snapshot, stableID string) []string {
	h := findHost(snap.Hosts, stableID)
	if h == nil {
		return nil
	}
	var out []string
	for _, a := range snap.Addresses {
		if a.HostID != nil && *a.HostID == h.ID {
			out = append(out, a.IP)
		}
	}
	return out
}

// A device that changes address keeps its identity: both addresses belong to
// one host keyed on the identifier, and an annotation made on the old
// provisional ip: host before 2.0 carries over with no migration.
func TestReaddressedDeviceKeepsIdentity(t *testing.T) {
	l := newIDLog(t)
	t0 := testT0
	for i := 0; i < 4; i++ {
		l.seen(t0.Add(time.Duration(i)*sweep), "192.0.2.10", udnA, keyF)
	}
	// A 1.x annotation on the provisional host, recorded against its address.
	l.annotate(observation.SubjectIPv4, "192.0.2.10", observation.AttrDisplayName, "media box")
	// DHCP hands it a new address; the old one is never seen again.
	for i := 5; i < 9; i++ {
		l.seen(t0.Add(time.Duration(i)*sweep), "192.0.2.20", udnA, keyF)
	}
	snap := l.rebuild()

	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{udnA}) {
		t.Fatalf("hosts = %v, want only %s", got, udnA)
	}
	if got := addrsOf(snap, udnA); !reflect.DeepEqual(got, []string{"192.0.2.10", "192.0.2.20"}) {
		t.Errorf("addresses = %v, want both", got)
	}
	if h := findHost(snap.Hosts, udnA); h.DisplayName != "media box" {
		t.Errorf("display name = %q, want the annotation made before the move", h.DisplayName)
	}
	if len(snap.SharedDeviceIDs) != 0 {
		t.Errorf("a move is sequential and must share nothing; shared = %v", snap.SharedDeviceIDs)
	}
}

// A host key copied into two VMs identifies neither. Once both answer at
// once, the link the key made is undone: each clone is its own host again,
// and an annotation made on the linked host is kept on both, not dropped.
func TestClonedHostKeyLinksNothing(t *testing.T) {
	l := newIDLog(t)
	t0 := testT0
	// The template's first VM alone for two sweeps: keyed on its host key.
	l.seen(t0, "192.0.2.30", keyF)
	l.seen(t0.Add(sweep), "192.0.2.30", keyF)
	if got := hostKeys(l.rebuild()); !reflect.DeepEqual(got, []string{keyF}) {
		t.Fatalf("before the clone: hosts = %v, want %s", got, keyF)
	}
	l.annotate(observation.SubjectHost, keyF, observation.AttrNotes, "built from the template")

	// The clone boots and both answer every sweep from now on.
	for i := 2; i < 5; i++ {
		at := t0.Add(time.Duration(i) * sweep)
		l.seen(at, "192.0.2.30", keyF)
		l.seen(at.Add(30*time.Second), "192.0.2.31", keyF)
	}
	snap := l.rebuild()

	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{"ip:192.0.2.30", "ip:192.0.2.31"}) {
		t.Fatalf("hosts = %v, want each clone on its own provisional key", got)
	}
	if !slices.Contains(snap.SharedDeviceIDs, keyF) {
		t.Errorf("shared = %v, want the cloned key marked shared", snap.SharedDeviceIDs)
	}
	for _, k := range []string{"ip:192.0.2.30", "ip:192.0.2.31"} {
		if h := findHost(snap.Hosts, k); h.Notes != "built from the template" {
			t.Errorf("%s notes = %q, want the annotation kept on both halves", k, h.Notes)
		}
	}
}

// Clones that each have their own UDN stay apart on the UDN, and the shared
// host key does not join them.
func TestSharedKeyDoesNotJoinDistinctDevices(t *testing.T) {
	l := newIDLog(t)
	for i := 0; i < 3; i++ {
		at := testT0.Add(time.Duration(i) * sweep)
		l.seen(at, "192.0.2.40", udnA, keyF)
		l.seen(at.Add(time.Minute), "192.0.2.41", udnB, keyF)
	}
	snap := l.rebuild()
	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{udnA, udnB}) {
		t.Fatalf("hosts = %v, want one per UDN", got)
	}
}

// A medium identifier never joins two devices that each have a different
// high one, even when the medium one was never seen on both at once (a clone
// made after the original was shut down).
func TestMediumLinkDoesNotOverruleHigh(t *testing.T) {
	l := newIDLog(t)
	for i := 0; i < 3; i++ {
		l.seen(testT0.Add(time.Duration(i)*sweep), "192.0.2.50", udnA, keyF)
	}
	for i := 4; i < 7; i++ {
		l.seen(testT0.Add(time.Duration(i)*sweep), "192.0.2.51", udnB, keyF)
	}
	snap := l.rebuild()
	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{udnA, udnB}) {
		t.Fatalf("hosts = %v, want the two UDNs kept apart", got)
	}
	if got := addrsOf(snap, udnB); !reflect.DeepEqual(got, []string{"192.0.2.51"}) {
		t.Errorf("%s addresses = %v", udnB, got)
	}
}

// Two identifiers seen together are one device, so a pass that misses the
// stronger one does not re-key the host.
func TestMissedProbeKeepsKey(t *testing.T) {
	l := newIDLog(t)
	l.seen(testT0, "192.0.2.60", udnA, keyG)
	l.seen(testT0.Add(sweep), "192.0.2.60", udnA, keyG)
	l.seen(testT0.Add(2*sweep), "192.0.2.60", keyG) // the SSDP reply was lost
	snap := l.rebuild()
	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{udnA}) {
		t.Fatalf("hosts = %v, want the key held at %s", got, udnA)
	}
}

// A host that later gains a MAC is re-keyed to it. Its older addresses, the
// annotation made on its identifier key and a merge that named that key all
// follow it to the MAC host.
func TestLateMACRekeysHost(t *testing.T) {
	l := newIDLog(t)
	const mac = "00:00:5e:00:53:10"
	t0 := testT0
	// Seen first at one address, then another, both routed: no MAC.
	l.seen(t0, "192.0.2.70", udnA)
	l.seen(t0.Add(sweep), "192.0.2.70", udnA)
	for i := 3; i < 5; i++ {
		l.seen(t0.Add(time.Duration(i)*sweep), "192.0.2.71", udnA)
	}
	// An unrelated provisional host the operator merged into it.
	l.seen(t0.Add(4*sweep), "192.0.2.99")
	if err := l.st.SetMerge(context.Background(), entity.HostMerge{Secondary: "ip:192.0.2.99", Primary: udnA}); err != nil {
		t.Fatal(err)
	}
	l.annotate(observation.SubjectHost, udnA, observation.AttrDisplayName, "printer")

	before := l.rebuild()
	if got := hostKeys(before); !reflect.DeepEqual(got, []string{udnA}) {
		t.Fatalf("before the MAC: hosts = %v, want only %s (the merge folds the third address in)", got, udnA)
	}

	// The device now shows up with its MAC (the sensor moved, or a controller
	// started reporting it) while it keeps answering with its UDN.
	for i := 6; i < 8; i++ {
		at := t0.Add(time.Duration(i) * sweep)
		l.bind(at, mac, "192.0.2.71")
		l.seen(at.Add(time.Second), "192.0.2.71", udnA)
	}
	snap := l.rebuild()

	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{"mac:" + mac}) {
		t.Fatalf("hosts = %v, want everything re-keyed to the MAC", got)
	}
	h := findHost(snap.Hosts, "mac:"+mac)
	if h.DisplayName != "printer" {
		t.Errorf("display name = %q, want the annotation to follow the re-key", h.DisplayName)
	}
	if got := addrsOf(snap, "mac:"+mac); !reflect.DeepEqual(got, []string{"192.0.2.70", "192.0.2.71", "192.0.2.99"}) {
		t.Errorf("addresses = %v, want the old address and the merged host's address too", got)
	}
}

// An address reused by a different device with a MAC does not drag the
// identifier that used to answer there onto that MAC.
func TestReusedAddressDoesNotAnchor(t *testing.T) {
	l := newIDLog(t)
	const mac = "00:00:5e:00:53:20"
	l.seen(testT0, "192.0.2.80", udnA)
	l.seen(testT0.Add(sweep), "192.0.2.80", udnA)
	// The device moves on; hours later a MAC device takes its old address.
	for i := 3; i < 5; i++ {
		l.seen(testT0.Add(time.Duration(i)*sweep), "192.0.2.81", udnA)
	}
	l.bind(testT0.Add(10*time.Hour), mac, "192.0.2.80")
	snap := l.rebuild()
	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{"mac:" + mac, udnA}) {
		t.Fatalf("hosts = %v", got)
	}
	if got := addrsOf(snap, udnA); !reflect.DeepEqual(got, []string{"192.0.2.81"}) {
		t.Errorf("%s addresses = %v, want only its current one", udnA, got)
	}
}

// An identifier seen while two different MACs held its addresses is shared:
// identifiers never join two MAC hosts.
func TestIdentifierUnderTwoMACsIsShared(t *testing.T) {
	l := newIDLog(t)
	const m1, m2 = "00:00:5e:00:53:31", "00:00:5e:00:53:32"
	for i := 0; i < 2; i++ {
		at := testT0.Add(time.Duration(i) * sweep)
		l.bind(at, m1, "192.0.2.90")
		l.seen(at.Add(time.Second), "192.0.2.90", keyF)
	}
	for i := 4; i < 6; i++ {
		at := testT0.Add(time.Duration(i) * sweep)
		l.bind(at, m2, "192.0.2.91")
		l.seen(at.Add(time.Second), "192.0.2.91", keyF)
	}
	l.seen(testT0.Add(6*sweep), "192.0.2.92", keyF) // a routed third address
	snap := l.rebuild()
	if !slices.Contains(snap.SharedDeviceIDs, keyF) {
		t.Errorf("shared = %v, want the key shared", snap.SharedDeviceIDs)
	}
	if findHost(snap.Hosts, "ip:192.0.2.92") == nil {
		t.Errorf("hosts = %v, want the routed address left provisional", hostKeys(snap))
	}
}

// Identity resolution is part of the replay, so it must be deterministic.
func TestIdentityReplayDeterministic(t *testing.T) {
	l := newIDLog(t)
	for i := 0; i < 3; i++ {
		at := testT0.Add(time.Duration(i) * sweep)
		l.seen(at, "192.0.2.100", udnA, keyF)
		l.seen(at, "192.0.2.101", udnB, keyF, keyG)
		l.seen(at, "192.0.2.102", keyG)
	}
	first := l.rebuild()
	for i := 0; i < 5; i++ {
		if again := l.rebuild(); !reflect.DeepEqual(first, again) {
			t.Fatalf("replay %d differs", i)
		}
	}
}

// A device leaves its address; hours later an unrelated device with no
// identifier answers there. The address is the new device's, not the old
// key's: it goes back to a provisional host, which takes the annotation.
func TestReusedAddressWithoutIdentifierLeavesTheKey(t *testing.T) {
	l := newIDLog(t)
	t0 := testT0
	for i := 0; i < 3; i++ {
		l.seen(t0.Add(time.Duration(i)*sweep), "192.0.2.10", udnA)
	}
	for i := 0; i < 3; i++ {
		at := t0.Add(6*time.Hour + time.Duration(i)*sweep)
		l.seen(at, "192.0.2.20", udnA)
		l.seen(at, "192.0.2.10") // a different device, no identifier
	}
	l.annotate(observation.SubjectIPv4, "192.0.2.10", observation.AttrDisplayName, "other box")
	snap := l.rebuild()
	if got := addrsOf(snap, udnA); !reflect.DeepEqual(got, []string{"192.0.2.20"}) {
		t.Errorf("%s addresses = %v, want only its new one", udnA, got)
	}
	h := findHost(snap.Hosts, "ip:192.0.2.10")
	if h == nil {
		t.Fatalf("hosts = %v, want ip:192.0.2.10 back as its own host", hostKeys(snap))
	}
	if h.DisplayName != "other box" {
		t.Errorf("ip:192.0.2.10 name = %q, want the annotation made on it", h.DisplayName)
	}
	if a := findHost(snap.Hosts, udnA); a.DisplayName != "" {
		t.Errorf("%s took the other device's name %q", udnA, a.DisplayName)
	}
}

// A device that stays put but stops presenting its identifier for longer
// than stale_after (its identity probe off, filtered or failing) while it
// keeps answering is still the same device: the host is not split into a new
// provisional one (2.0 B1).
func TestIdentifierUnseenPastStaleAfterKeepsTheHost(t *testing.T) {
	l := newIDLog(t)
	t0 := testT0
	l.seen(t0, "192.0.2.11", udnA)
	l.seen(t0.Add(sweep), "192.0.2.11", udnA)
	for h := 1; h <= 30; h++ {
		l.seen(t0.Add(time.Duration(h)*time.Hour), "192.0.2.11")
	}
	snap := l.rebuild()
	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{udnA}) {
		t.Errorf("hosts = %v, want the address kept on %s", got, udnA)
	}
}

// A device with an identifier leaves for good and one with none takes its
// address. After claimCeiling the old identifier's claim ends, so the address
// is keyed as its own and the old host does not absorb the newcomer's name.
func TestVanishedIdentifierReleasesAddressAfterCeiling(t *testing.T) {
	l := newIDLog(t)
	t0 := testT0
	for i := 0; i < 3; i++ {
		l.seen(t0.Add(time.Duration(i)*sweep), "192.0.2.10", udnA)
	}
	for d := 1; d <= 30; d++ {
		at := t0.Add(time.Duration(d) * 24 * time.Hour)
		l.seen(at, "192.0.2.10")
		l.rec(at, observation.SourceActiveRDNS, observation.SubjectIPv4, "192.0.2.10", observation.AttrHostname, "newcomer-printer", 80)
	}
	snap := l.rebuild()
	if got := hostKeys(snap); !reflect.DeepEqual(got, []string{"ip:192.0.2.10"}) {
		t.Errorf("hosts = %v, want the address keyed as its own", got)
	}
}

// A confident source that named the address while the identifier was there
// and names it differently since ends the claim before the ceiling. The same
// name, a day later, does not.
func TestRenamedAddressEndsTheClaim(t *testing.T) {
	for _, tc := range []struct {
		later string
		want  []string
	}{
		{"newcomer-printer", []string{"ip:192.0.2.10"}},
		{"bench-tv", []string{udnA}},
	} {
		l := newIDLog(t)
		t0 := testT0
		for i := 0; i < 3; i++ {
			at := t0.Add(time.Duration(i) * sweep)
			l.seen(at, "192.0.2.10", udnA)
			l.rec(at, observation.SourceActiveRDNS, observation.SubjectIPv4, "192.0.2.10", observation.AttrHostname, "bench-tv", 80)
		}
		at := t0.Add(36 * time.Hour)
		l.seen(at, "192.0.2.10")
		l.rec(at, observation.SourceActiveRDNS, observation.SubjectIPv4, "192.0.2.10", observation.AttrHostname, tc.later, 80)
		if got := hostKeys(l.rebuild()); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("named %q later: hosts = %v, want %v", tc.later, got, tc.want)
		}
	}
}

// A device that moves keeps its old address as history when nothing else
// answers there, as a MAC host keeps a stale address.
func TestMovedDeviceKeepsQuietOldAddress(t *testing.T) {
	l := newIDLog(t)
	t0 := testT0
	l.seen(t0, "192.0.2.12", udnA)
	l.seen(t0.Add(6*time.Hour), "192.0.2.21", udnA)
	snap := l.rebuild()
	if got := addrsOf(snap, udnA); !reflect.DeepEqual(got, []string{"192.0.2.12", "192.0.2.21"}) {
		t.Errorf("addresses = %v, want both", got)
	}
}

// Another device with its own identifier on the old address takes it.
func TestReusedAddressWithOtherIdentifier(t *testing.T) {
	l := newIDLog(t)
	t0 := testT0
	for i := 0; i < 3; i++ {
		l.seen(t0.Add(time.Duration(i)*sweep), "192.0.2.10", udnA)
	}
	for i := 0; i < 3; i++ {
		at := t0.Add(6*time.Hour + time.Duration(i)*sweep)
		l.seen(at, "192.0.2.20", udnA)
		l.seen(at, "192.0.2.10", keyG)
	}
	snap := l.rebuild()
	if got := addrsOf(snap, udnA); !reflect.DeepEqual(got, []string{"192.0.2.20"}) {
		t.Errorf("%s addresses = %v", udnA, got)
	}
	if got := addrsOf(snap, keyG); !reflect.DeepEqual(got, []string{"192.0.2.10"}) {
		t.Errorf("%s addresses = %v", keyG, got)
	}
}

// Compaction keeps only the first and latest of each repeated observation,
// which deletes the sightings that proved two clones answered at once. The
// identifier must stay shared afterward.
func TestSharedSurvivesCompaction(t *testing.T) {
	l := newIDLog(t)
	ctx := context.Background()
	t0 := testT0
	for i := 0; i < 72*4; i++ {
		at := t0.Add(time.Duration(i) * sweep)
		l.seen(at, "192.0.2.30", keyF)
		if i >= 12*4 && i < 36*4 {
			l.seen(at.Add(30*time.Second), "192.0.2.31", keyF)
		}
	}
	want := []string{"ip:192.0.2.30", "ip:192.0.2.31"}
	check := func(when string) {
		t.Helper()
		snap := l.rebuild()
		if got := hostKeys(snap); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: hosts = %v, want %v", when, got, want)
		}
		if !reflect.DeepEqual(snap.SharedDeviceIDs, []string{keyF}) {
			t.Errorf("%s: shared = %v, want %s", when, snap.SharedDeviceIDs, keyF)
		}
	}
	check("before compaction")
	now := l.last.Add(time.Minute)
	if _, err := New(l.st, nil, Params{Now: func() time.Time { return now }}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	n, err := l.st.CompactLog(ctx)
	if err != nil || n == 0 {
		t.Fatalf("compaction removed %d rows (err %v); the test needs it to remove the overlap", n, err)
	}
	check("after compaction")
}
