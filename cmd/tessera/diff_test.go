package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/breed007/Tessera/internal/diff"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/store"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

var update = flag.Bool("update", false, "rewrite golden files")

// TestMain lets the test binary stand in for a tessera binary, so -against can
// be exercised end to end without building one.
func TestMain(m *testing.M) {
	// Never pick up a config installed on the machine running the tests.
	standardConfigPath = filepath.Join(os.TempDir(), "tessera-diff-test-no-such-config.yaml")
	if os.Getenv("TESSERA_TEST_AS_CLI") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Invented network: RFC 5737 addresses, RFC 7042 documentation MACs.
const (
	macPrinter = "00:00:5e:00:53:11"
	macServer  = "00:00:5e:00:53:12"
	macGone    = "00:00:5e:00:53:13"
	macLate    = "00:00:5e:00:53:14"
	macNew     = "00:00:5e:00:53:15"
	ipPrinter  = "192.0.2.11"
	ipServer   = "192.0.2.12"
	ipGone     = "192.0.2.13"
	ipLate     = "192.0.2.14"
	ipNew      = "192.0.2.15"
	// Routed, no MAC (2.0 E4): one device seen at two addresses, and a host
	// key that turns out to be cloned.
	ipMovedA = "192.0.2.21"
	ipMovedB = "192.0.2.22"
	ipCloneA = "192.0.2.23"
	ipCloneB = "192.0.2.24"
	udnMoved = "udn:00000000-0000-4000-8000-000000000021"
)

// keyClone is a fingerprint of no real key.
var keyClone = observation.SSHFingerprintID([]byte("diff test cloned host key"))

// wait moves the seeder's clock, so two sightings are a sweep apart rather
// than a second.
func (s *seeder) wait(d time.Duration) { s.at = s.at.Add(d) }

func (s *seeder) deviceID(ip, id string) {
	s.rec(observation.SourceActiveSSH, observation.SubjectIPv4, ip, observation.AttrDeviceID, id, observation.ConfDeviceIDMedium)
}

type seeder struct {
	t    *testing.T
	st   *sqlite.Store
	sink *observation.Sink
	at   time.Time
}

func (s *seeder) rec(src observation.Source, typ observation.SubjectType, subj string, attr observation.Attribute, val string, conf int) {
	s.t.Helper()
	s.at = s.at.Add(time.Second)
	if _, err := s.sink.Record(context.Background(), src, typ, subj, attr, val, conf, observation.At(s.at)); err != nil {
		s.t.Fatalf("record %s %s: %v", subj, attr, err)
	}
}

func (s *seeder) host(mac, ip string, ports ...string) {
	s.rec(observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip, 90)
	for _, p := range ports {
		s.rec(observation.SourceActiveTCP, observation.SubjectIPv4, ip, observation.AttrOpenPort, p, 90)
	}
}

func (s *seeder) rebuild() {
	s.t.Helper()
	now := s.at
	if _, err := reconcile.New(s.st, nil, reconcile.Params{Now: func() time.Time { return now }}).Rebuild(context.Background()); err != nil {
		s.t.Fatal(err)
	}
}

// newDiffDB writes a database whose stored entities came from this build.
func newDiffDB(t *testing.T) (string, *seeder) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := &seeder{t: t, st: st, sink: observation.NewSink("seed", st),
		at: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	s.host(macPrinter, ipPrinter, "tcp/9100")
	s.host(macServer, ipServer, "tcp/32400")
	s.host(macGone, ipGone, "tcp/22")
	// A host seen only by address so far: keyed ip:… until its MAC arrives.
	s.rec(observation.SourceActiveTCP, observation.SubjectIPv4, ipLate, observation.AttrOpenPort, "tcp/22", 90)
	// Two routed addresses, each its own provisional host for now.
	s.rec(observation.SourceActiveTCP, observation.SubjectIPv4, ipMovedA, observation.AttrOpenPort, "tcp/80", 90)
	s.rec(observation.SourceActiveTCP, observation.SubjectIPv4, ipMovedB, observation.AttrOpenPort, "tcp/80", 90)
	// A host key seen at one address and, a sweep later, at another: so far
	// that reads as one device that moved, and keys one host.
	s.deviceID(ipCloneA, keyClone)
	s.wait(20 * time.Minute)
	s.deviceID(ipCloneB, keyClone)
	s.rebuild()
	return path, s
}

// closeDB closes the writer so the file on disk is complete and alone (SQLite
// checkpoints and removes the -wal on the last close).
func (s *seeder) closeDB() {
	s.t.Helper()
	if err := s.st.Close(); err != nil {
		s.t.Fatal(err)
	}
}

type fileState struct {
	sum     [32]byte
	mode    os.FileMode
	mtime   time.Time
	entries []string
}

func snapshotFile(t *testing.T, path string) fileState {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	des, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range des {
		names = append(names, d.Name())
	}
	sort.Strings(names)
	return fileState{sum: sha256.Sum256(b), mode: info.Mode(), mtime: info.ModTime(), entries: names}
}

func assertUntouched(t *testing.T, path string, before fileState) {
	t.Helper()
	after := snapshotFile(t, path)
	if after.sum != before.sum {
		t.Error("input checksum changed")
	}
	if after.mode != before.mode {
		t.Errorf("input mode changed: %v -> %v", before.mode, after.mode)
	}
	if !after.mtime.Equal(before.mtime) {
		t.Errorf("input mtime changed: %v -> %v", before.mtime, after.mtime)
	}
	if strings.Join(after.entries, ",") != strings.Join(before.entries, ",") {
		t.Errorf("files beside the input changed: %v -> %v", before.entries, after.entries)
	}
	for _, suf := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Stat(path + suf); err == nil {
			t.Errorf("%s left beside the input", suf)
		}
	}
}

func runDiff(t *testing.T, args ...string) (int, string, error) {
	t.Helper()
	var out bytes.Buffer
	code, err := diffMain(context.Background(), args, &out)
	return code, out.String(), err
}

func TestDiffAgainstWritingBuildIsEmpty(t *testing.T) {
	path, s := newDiffDB(t)
	s.closeDB()
	if err := os.Chmod(path, 0o444); err != nil { // read-only input must still work
		t.Fatal(err)
	}
	before := snapshotFile(t, path)

	code, out, err := runDiff(t, "-db", path)
	if err != nil || code != diffSame {
		t.Fatalf("exit %d, err %v, want 0\n%s", code, err, out)
	}
	if !strings.Contains(out, "no differences") {
		t.Errorf("text output does not say so:\n%s", out)
	}
	code, out, _ = runDiff(t, "-db", path, "-json")
	var rep diff.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != diffSame || !rep.Empty() {
		t.Fatalf("json: exit %d, err %v, report %+v", code, err, rep)
	}
	assertUntouched(t, path, before)
}

// mutate changes the log after the stored entities were written, so a replay
// disagrees with them in every way a report has a section for.
func mutate(t *testing.T, s *seeder) {
	t.Helper()
	ctx := context.Background()
	// changed: an operator name and class on the printer
	s.rec(observation.SourceManual, observation.SubjectMAC, macPrinter, observation.AttrDisplayName, "front-office-printer", 100)
	s.rec(observation.SourceManual, observation.SubjectMAC, macPrinter, observation.AttrDeviceClass, "server", 100)
	// re-keyed: the address-only host's MAC arrives
	s.rec(observation.SourcePassiveARP, observation.SubjectMAC, macLate, observation.AttrIPBinding, ipLate, 90)
	// appeared
	s.host(macNew, ipNew, "tcp/9100")
	// disappeared: forgotten from the log, still in the stored entities
	if _, err := s.st.ForgetSubjects(ctx, "", []string{macGone, ipGone}); err != nil {
		t.Fatal(err)
	}
	// joined: the two routed addresses turn out to be one device that moved
	s.wait(20 * time.Minute)
	s.deviceID(ipMovedA, udnMoved)
	s.wait(20 * time.Minute)
	s.deviceID(ipMovedB, udnMoved)
	// split: both addresses answer with the host key in the same sweep, so
	// it is shared and the host it keyed comes apart
	s.deviceID(ipCloneA, keyClone)
	s.deviceID(ipCloneB, keyClone)
}

func TestDiffReportsEveryKindAndMatchesGolden(t *testing.T) {
	path, s := newDiffDB(t)
	mutate(t, s)
	s.closeDB()
	before := snapshotFile(t, path)

	code, out, err := runDiff(t, "-db", path, "-json")
	if err != nil || code != diffDiffer {
		t.Fatalf("exit %d, err %v, want 1\n%s", code, err, out)
	}
	checkGolden(t, "diff_report.golden.json", out)

	code, text, err := runDiff(t, "-db", path)
	if err != nil || code != diffDiffer {
		t.Fatalf("text: exit %d, err %v", code, err)
	}
	checkGolden(t, "diff_report.golden.txt", text)
	assertUntouched(t, path, before)
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	golden := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch (run with -update after checking the change):\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func TestDiffErrorsExitTwo(t *testing.T) {
	dir := t.TempDir()
	notTessera := filepath.Join(dir, "other.db")
	db, err := sql.Open("sqlite", notTessera)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE t (x)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	before := snapshotFile(t, notTessera)

	for name, args := range map[string][]string{
		"no -db":          {},
		"missing file":    {"-db", filepath.Join(dir, "absent.db")},
		"a directory":     {"-db", dir},
		"not tessera":     {"-db", notTessera},
		"bad flag":        {"-db", notTessera, "-nope"},
		"replay+against":  {"-db", notTessera, "-replay", "-against", "x"},
		"against nothing": {"-db", notTessera, "-against", filepath.Join(dir, "absent-binary")},
	} {
		code, _, err := runDiff(t, args...)
		if code != diffError || err == nil {
			t.Errorf("%s: exit %d, err %v, want 2 and an error", name, code, err)
		}
	}
	assertUntouched(t, notTessera, before)

	// -config problems are errors on a database that would otherwise diff
	// cleanly: an empty value is not "none", and a typo in an explicit path is
	// not a permissions problem.
	good, gs := newDiffDB(t)
	gs.closeDB()
	if code, _, err := runDiff(t, "-db", good, "-config", ""); code != diffError || err == nil || !strings.Contains(err.Error(), "-config is empty") {
		t.Errorf("empty -config: exit %d, err %v, want 2 and an empty-value error", code, err)
	}
	code, _, err := runDiff(t, "-db", good, "-config", filepath.Join(dir, "absent.yaml"))
	if code != diffError {
		t.Errorf("missing explicit -config: exit %d, want 2", code)
	}
	if err == nil || strings.Contains(err.Error(), "run as a user") || !strings.Contains(err.Error(), "check the path") {
		t.Errorf("missing explicit -config: %v, want a check-the-path hint", err)
	}

	// Through the dispatcher, the status reaches the process.
	var st exitStatus
	err = run([]string{"diff", "-db", filepath.Join(dir, "absent.db")})
	if !asExit(err, &st) || st.code != diffError {
		t.Errorf("run: %v, want exit status 2", err)
	}
}

func asExit(err error, st *exitStatus) bool {
	e, ok := err.(exitStatus)
	if ok {
		*st = e
	}
	return ok
}

// A database from before a schema change is copied and migrated in a temporary
// file. The input keeps its old schema, and fields the old schema could not
// record are not reported as changed.
func TestDiffOlderSchemaMigratesACopy(t *testing.T) {
	const keep = 18 // before os_version (0019) and provenance (0020)
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	all, err := filepath.Glob("../../internal/store/sqlite/migrations/*.up.sql")
	if err != nil || len(all) <= keep {
		t.Fatalf("migrations: %v (%d)", err, len(all))
	}
	sort.Strings(all)
	old := fstest.MapFS{}
	for _, p := range all[:keep] {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		old[filepath.Base(p)] = &fstest.MapFile{Data: b}
	}
	if err := store.RunMigrations(context.Background(), db, fs.FS(old)); err != nil {
		t.Fatal(err)
	}
	// One host, written the way a build of that schema stored it.
	stamp := "2026-03-01T12:00:01.000Z"
	if _, err := db.Exec(`INSERT INTO observations (observed_at, source, collector_id, subject_type, subject, attribute, value, confidence)
		VALUES (?, 'passive_arp', 'seed', 'mac', ?, 'ip_binding', ?, 90)`, stamp, macPrinter, ipPrinter); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO hosts (id, stable_id, display_name, device_class, os_guess, model, firmware, confidence, first_seen, last_seen)
		VALUES (1, ?, '', '', '', '', '', 0, ?, ?)`, "mac:"+macPrinter, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO interfaces (host_id, mac) VALUES (1, ?)`, macPrinter); err != nil {
		t.Fatal(err)
	}
	db.Close()
	before := snapshotFile(t, path)

	code, out, err := runDiff(t, "-db", path, "-json")
	if err != nil {
		t.Fatalf("exit %d: %v", code, err)
	}
	var rep diff.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.NotCompared, ",") != "os_version,provenance" {
		t.Errorf("not_compared = %v", rep.NotCompared)
	}
	if code != diffSame || !rep.Empty() {
		t.Errorf("exit %d, report %+v; want the one host unchanged", code, rep)
	}
	assertUntouched(t, path, before)

	db, err = sql.Open("sqlite", path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(1) FROM schema_migrations`).Scan(&n); err != nil || n != keep {
		t.Errorf("input now records %d migrations (err %v), want %d", n, err, keep)
	}
}

// -against reads another build's `diff -replay`. Here the other build is this
// one, so the comparison is empty; a binary without the replay output is an
// error, not "no differences".
func TestDiffAgainstAnotherBinary(t *testing.T) {
	path, s := newDiffDB(t)
	mutate(t, s) // the stored entities now disagree; -against must ignore them
	s.closeDB()
	before := snapshotFile(t, path)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TESSERA_TEST_AS_CLI", "1")

	code, out, err := runDiff(t, "-db", path, "-against", self)
	if err != nil || code != diffSame {
		t.Fatalf("exit %d, err %v, want 0\n%s", code, err, out)
	}

	script := filepath.Join(t.TempDir(), "old-tessera")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'unknown command \"diff\"' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, err = runDiff(t, "-db", path, "-against", script)
	if code != diffError || err == nil || !strings.Contains(err.Error(), "diff -replay") {
		t.Errorf("old binary: exit %d, err %v; want 2 naming the requirement", code, err)
	}
	assertUntouched(t, path, before)
}

// A -wal beside the input (a copy taken without a checkpoint) is replayed too,
// and neither file is changed.
func TestDiffReadsUncheckpointedWAL(t *testing.T) {
	path, s := newDiffDB(t)
	// Hold the writer open so the newest rows live only in the -wal, then copy
	// both files elsewhere as an operator might.
	s.host(macNew, ipNew, "tcp/9100")
	dir := t.TempDir()
	cp := filepath.Join(dir, "copy.db")
	for _, suf := range []string{"", "-wal"} {
		b, err := os.ReadFile(path + suf)
		if err != nil {
			t.Fatalf("read %s: %v", suf, err)
		}
		if err := os.WriteFile(cp+suf, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	walBefore := snapshotFile(t, cp+"-wal")
	dbBefore := snapshotFile(t, cp)

	code, out, err := runDiff(t, "-db", cp, "-json")
	if err != nil || code != diffDiffer {
		t.Fatalf("exit %d, err %v\n%s", code, err, out)
	}
	var rep diff.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Appeared) != 1 || rep.Appeared[0].Key != "mac:"+macNew {
		t.Errorf("appeared = %+v, want the host only the -wal holds", rep.Appeared)
	}
	if snapshotFile(t, cp).sum != dbBefore.sum || snapshotFile(t, cp+"-wal").sum != walBefore.sum {
		t.Error("input or its -wal changed")
	}
	if _, err := os.Stat(cp + "-shm"); err == nil {
		t.Error("-shm created beside the input")
	}
}

// FromSnapshot keys a host's identifiers by host id; keep the reduction honest.
func TestFromSnapshotCarriesIdentifiers(t *testing.T) {
	id := int64(1)
	got := diff.FromSnapshot(entity.Snapshot{
		Hosts:      []entity.Host{{ID: 1, StableID: "mac:" + macPrinter}},
		Interfaces: []entity.Interface{{HostID: 1, MAC: macPrinter}},
		Addresses:  []entity.Address{{IP: ipPrinter, HostID: &id}},
	})
	if len(got) != 1 || got[0].MACs[0] != macPrinter || got[0].Addresses[0] != ipPrinter {
		t.Errorf("FromSnapshot = %+v", got)
	}
}
