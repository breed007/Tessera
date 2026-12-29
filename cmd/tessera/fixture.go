package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/app"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/fixture"
	"github.com/breed007/Tessera/internal/netid"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/store"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// cmdFixture captures a regression fixture from a live install.
//
// The point is hardware the maintainer will never own. A contributor whose
// doorbell is misidentified captures the evidence once; from then on the
// identification path for that device is tested in CI on machines that have
// never seen it.
//
// The captured `expect` block is CURRENT BEHAVIOR, not desired behavior. That
// is deliberate: for a working device it locks in what already happens, and for
// a broken one the contributor edits the block to what should happen, and the
// fixture becomes a failing test that describes the bug precisely.
func cmdFixture(args []string) error {
	fs := flag.NewFlagSet("fixture", flag.ContinueOnError)
	configPath := fs.String("config", "configs/tessera.example.yaml", "path to config file")
	subject := fs.String("subject", "", "host to capture: a MAC, an IP, or a stable id")
	out := fs.String("out", "", "output file (default: <name>.json in the working directory)")
	name := fs.String("name", "", "fixture name (default: derived from the subject)")
	note := fs.String("note", "", "what the device really is, and anything a reader needs")
	noRedact := fs.Bool("no-redact", false, "DANGEROUS: keep real identifiers; never for a fixture you intend to share")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *subject == "" {
		return fmt.Errorf("fixture: -subject is required (a MAC, an IP, or a stable id)")
	}

	cfg, log, err := loadConfig([]string{"-config", *configPath}, "fixture", false)
	if err != nil {
		return err
	}
	ctx := context.Background()
	// Read the install as it stands, beside a running daemon if there is
	// one: read-only, with no migration, no restore swap and no setup token,
	// so capturing a fixture never changes the install it reads.
	if cfg.Storage.Driver != "sqlite" {
		return app.Refused(fmt.Errorf("fixture: storage driver %q is not supported", cfg.Storage.Driver))
	}
	// OpenReadOnly takes a file, so a query or a file: URI is resolved to
	// the file it names first.
	if err := sqlite.CheckDSN(cfg.Storage.DSN); err != nil {
		return app.Refused(fmt.Errorf("fixture: %w", err))
	}
	dbFile, ok := sqlite.DatabaseFile(cfg.Storage.DSN)
	if !ok {
		return app.Refused(errors.New("fixture: storage.dsn names an in-memory database; point it at the database file"))
	}
	st, err := sqlite.OpenReadOnly(dbFile)
	if err != nil {
		return fmt.Errorf("fixture: %w", err)
	}
	defer st.Close()
	if err := st.CheckSchemaIsCurrent(ctx); err != nil {
		switch {
		case errors.Is(err, sqlite.ErrNewerSchema):
			return fmt.Errorf("fixture: %s was %w; capture with that version of tessera", dbFile, err)
		case errors.Is(err, sqlite.ErrOlderSchema):
			return fmt.Errorf("fixture: %s is %w; start the upgraded daemon once (or run tessera migrate with it stopped), then capture", dbFile, err)
		}
		return fmt.Errorf("fixture: %s: %w", dbFile, err)
	}
	a := readOnlyInstall{st}

	snap, err := a.Store().LoadEntities(ctx)
	if err != nil {
		return err
	}
	host, ok := findFixtureHost(snap, *subject)
	if !ok {
		return fmt.Errorf("fixture: no host matching %q — check the inventory for its MAC, IP or stable id", *subject)
	}

	// Everything keyed to this host: its stable id, its MACs, its addresses.
	// Identification reasons across all three, so a fixture missing any of them
	// would not reproduce.
	subjects := []string{host.StableID}
	if v := strings.TrimPrefix(host.StableID, "mac:"); v != host.StableID {
		subjects = append(subjects, v)
	}
	if v := strings.TrimPrefix(host.StableID, "ip:"); v != host.StableID {
		subjects = append(subjects, v)
	}
	for _, i := range snap.Interfaces {
		if i.HostID == host.ID {
			subjects = append(subjects, i.MAC)
		}
	}
	for _, ad := range snap.Addresses {
		if ad.HostID != nil && *ad.HostID == host.ID {
			subjects = append(subjects, ad.IP)
		}
	}

	obs, err := a.Store().ForSubjects(ctx, dedupeStrings(subjects))
	if err != nil {
		return err
	}
	if len(obs) == 0 {
		return fmt.Errorf("fixture: no observations for %q", *subject)
	}

	fxName := *name
	if fxName == "" {
		fxName = fixtureNameFor(host)
	}
	f := fixture.FromObservations(fxName, obs)
	f.Note = *note
	f.Description = fmt.Sprintf("Captured from a live install: %s", hostSummary(host))
	// Only the identity for now; the fields are filled in AFTER redaction, from
	// a replay of what the fixture will actually contain — see below.
	f.Expect = fixture.Expect{Hosts: []map[string]string{{"stable_id": host.StableID}}}

	if *noRedact {
		fmt.Fprintln(os.Stderr,
			"WARNING: -no-redact keeps real hostnames, addresses and MAC addresses.\n"+
				"         Do not share this file. A fixture from a real network is a floor\n"+
				"         plan of a home: hostnames carry people's names and a MAC is a\n"+
				"         permanent hardware identifier.")
	} else {
		// Other devices' names too: a banner on this one can quote them.
		r := fixture.NewRedactor()
		if ns, ok := a.Store().(interface {
			KnownNames(context.Context) ([]string, error)
		}); ok {
			names, err := ns.KnownNames(ctx)
			if err != nil {
				return err
			}
			r.KnowOthers(names...)
		}
		r.Redact(f)
	}

	// THE EXPECTATION IS TAKEN FROM A REPLAY OF THE FIXTURE, NOT FROM THE LIVE
	// ENTITY. Redaction rewrites hostnames to host-N, and several inference
	// rules key on the hostname — so a device the live install classed via
	// hostname:esp-iot or hostname:camera would replay to nothing, and a
	// fixture captured from the live answer would fail the moment it joined the
	// corpus. Replaying the redacted observations through a throwaway
	// reconciler records what the corpus will genuinely see, which is the only
	// thing worth telling the contributor is "what Tessera does today".
	replayed, err := expectFromReplay(ctx, f, f.Expect.Hosts[0]["stable_id"], log)
	if err != nil {
		return fmt.Errorf("fixture: replay: %w", err)
	}
	f.Expect.Hosts[0] = replayed
	if len(replayed) == 1 {
		fmt.Fprintln(os.Stderr,
			"NOTE: after redaction this device replays with NO classification. The live\n"+
				"      install identified it from a signal redaction removes (usually its\n"+
				"      hostname). The fixture is still valid — it documents that the\n"+
				"      redacted evidence alone is not enough — but if you expected a class,\n"+
				"      the fix belongs in a probe or vendor rule, not a hostname rule.")
	}

	path := *out
	if path == "" {
		path = fxName + ".json"
	}
	if err := fixture.Save(path, f); err != nil {
		return err
	}

	fmt.Printf("wrote %s — %d observations, redacted=%v\n", path, len(f.Observations), f.Redacted)
	fmt.Println()
	fmt.Println("The `expect` block records what Tessera does TODAY, not what it should do.")
	fmt.Println("If this device is identified correctly, the fixture locks that in.")
	fmt.Println("If it is not, edit `expect` to the right answer — the fixture then")
	fmt.Println("becomes a failing test that describes the bug exactly.")
	return nil
}

// expectFromReplay folds the fixture through a throwaway store and reconciler
// and returns the resulting host's identification — the same path the corpus
// test uses, so what is recorded here is what the corpus will assert.
func expectFromReplay(ctx context.Context, f *fixture.Fixture, stableID string, log *slog.Logger) (map[string]string, error) {
	dir, err := os.MkdirTemp("", "tessera-fixture-replay-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	st, err := sqlite.Open(filepath.Join(dir, "replay.db"))
	if err != nil {
		return nil, err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return nil, err
	}

	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	sink := observation.NewSink("fixture-replay", st)
	last := t0
	for _, o := range f.Replay(t0) {
		if _, err := sink.Record(ctx, o.Source, o.SubjectType, o.Subject,
			o.Attribute, o.Value, o.Confidence, observation.At(o.ObservedAt)); err != nil {
			return nil, err
		}
		if o.ObservedAt.After(last) {
			last = o.ObservedAt
		}
	}
	for _, m := range f.Merges {
		if err := st.SetMerge(ctx, entity.HostMerge{Secondary: m.Secondary, Primary: m.Primary, CreatedAt: t0}); err != nil {
			return nil, err
		}
	}
	recon := reconcile.New(st, log, reconcile.Params{Now: func() time.Time { return last.Add(time.Minute) }})
	if _, err := recon.Rebuild(ctx); err != nil {
		return nil, err
	}
	snap, err := st.LoadEntities(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range snap.Hosts {
		if h.StableID == stableID {
			return expectFor(h), nil
		}
	}
	// The host did not fold at all — still a valid (if empty) expectation.
	return map[string]string{"stable_id": stableID}, nil
}

// findFixtureHost resolves a MAC, IP or stable id to a host.
func findFixtureHost(snap entity.Snapshot, subject string) (entity.Host, bool) {
	byID := map[int64]entity.Host{}
	for _, h := range snap.Hosts {
		if h.StableID == subject {
			return h, true
		}
		byID[h.ID] = h
	}
	if mac, err := netid.NormalizeMAC(subject); err == nil {
		for _, i := range snap.Interfaces {
			if i.MAC == mac {
				if h, ok := byID[i.HostID]; ok {
					return h, true
				}
			}
		}
	}
	for _, a := range snap.Addresses {
		if a.IP == subject && a.HostID != nil {
			if h, ok := byID[*a.HostID]; ok {
				return h, true
			}
		}
	}
	return entity.Host{}, false
}

// expectFor records the host's current identification, omitting empty fields so
// the fixture asserts only what there is an answer for.
func expectFor(h entity.Host) map[string]string {
	e := map[string]string{"stable_id": h.StableID}
	for k, v := range map[string]string{
		"device_class": h.DeviceClass,
		"os_guess":     h.OSGuess,
		"os_version":   h.OSVersion,
		"model":        h.Model,
		"firmware":     h.Firmware,
	} {
		if v != "" {
			e[k] = v
		}
	}
	return e
}

func hostSummary(h entity.Host) string {
	parts := []string{}
	for _, v := range []string{h.DeviceClass, h.OSGuess, h.Model} {
		if v != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		return "unidentified"
	}
	return strings.Join(parts, " · ")
}

// fixtureNameFor derives a filename-safe name from what is known, avoiding the
// host's own name — which is exactly the thing redaction removes.
func fixtureNameFor(h entity.Host) string {
	base := h.DeviceClass
	if base == "" {
		base = "unidentified"
	}
	if h.OSGuess != "" {
		base += "-" + h.OSGuess
	}
	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '/' || r == '.':
			b.WriteRune('-')
		}
	}
	return strings.Trim(strings.ReplaceAll(b.String(), "--", "-"), "-")
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// readOnlyInstall gives the capture code the one thing it used from the
// app: the store.
type readOnlyInstall struct{ st *sqlite.Store }

func (r readOnlyInstall) Store() store.Store { return r.st }
