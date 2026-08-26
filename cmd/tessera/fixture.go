package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/breed007/Tessera/internal/app"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/fixture"
	"github.com/breed007/Tessera/internal/netid"
)

// cmdFixture captures a regression fixture from a live install.
//
// The point is hardware the maintainer will never own. A contributor whose
// doorbell is misidentified captures the evidence once; from then on the
// identification path for that device is tested in CI on machines that have
// never seen it.
//
// The captured `expect` block is CURRENT BEHAVIOUR, not desired behaviour. That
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

	cfg, log, err := loadConfig([]string{"-config", *configPath}, "fixture")
	if err != nil {
		return err
	}
	ctx := context.Background()
	a, err := app.New(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer a.Close()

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
	f.Expect = fixture.Expect{Hosts: []map[string]string{expectFor(host)}}

	if *noRedact {
		fmt.Fprintln(os.Stderr,
			"WARNING: -no-redact keeps real hostnames, addresses and MAC addresses.\n"+
				"         Do not share this file. A fixture from a real network is a floor\n"+
				"         plan of a home: hostnames carry people's names and a MAC is a\n"+
				"         permanent hardware identifier.")
	} else {
		fixture.NewRedactor().Redact(f)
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
