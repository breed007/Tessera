// Package fixture is the identification regression corpus: a slice of the
// observation log plus the entities it should fold into.
//
// WHY THIS EXISTS. Tessera identifies devices its maintainer does not own, and
// cannot own — there is no Windows Server, no Android handset and no ChromeOS
// device on any one person's network. A detection contributed for hardware
// nobody here has is otherwise untestable forever, and a later change that
// silently breaks it is invisible until someone reports it.
//
// The architecture makes the fix cheap: because entities are rebuilt from the
// log (§2), a set of observations and the expected result is a complete,
// deterministic test of the whole identification path — no network, no hardware,
// no mocking. A contributor captures the evidence once; it regression-tests
// forever.
//
// TIME IS RELATIVE ON PURPOSE. Observations carry offsets from the fixture's own
// t0, not wall-clock timestamps. Confidence decays with age (§3.3), so a fixture
// pinned to absolute dates would drift toward zero confidence as it aged and
// start failing on a calendar rather than on a code change.
package fixture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// Fixture is one captured scenario.
type Fixture struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`

	// Redacted records that identifiers were scrubbed on capture — the fixture
	// came from a real network and was cleaned. See Redact for the guarantee.
	Redacted bool `json:"redacted"`

	// Synthetic records that the fixture was invented rather than captured, so
	// there was never anything to scrub.
	//
	// The distinction matters to a reviewer: `redacted` says a real network was
	// cleaned up and the cleaning has to be trusted; `synthetic` says no real
	// network was ever involved. Both are safe to publish, and the corpus
	// requires one or the other.
	Synthetic bool `json:"synthetic,omitempty"`

	// CapturedAt is a date, deliberately not a timestamp — provenance for the
	// reader without pinning the fixture to a moment.
	CapturedAt string `json:"captured_at,omitempty"`

	// Note carries anything a reader needs that the data cannot say itself:
	// what the device actually is, why the expectation is what it is.
	Note string `json:"note,omitempty"`

	Observations []Observation `json:"observations"`
	Expect       Expect        `json:"expect"`
}

// Observation is one log entry with a relative time.
type Observation struct {
	OffsetSeconds int    `json:"offset_seconds"`
	Source        string `json:"source"`
	SubjectType   string `json:"subject_type"`
	Subject       string `json:"subject"`
	Attribute     string `json:"attribute"`
	Value         string `json:"value"`
	Confidence    int    `json:"confidence"`
}

// Expect is what the reconciler should produce.
//
// Host expectations are PARTIAL: only the keys present are asserted. A fixture
// about Windows identification should not start failing because an unrelated
// field was added to the entity, and a contributor should not have to spell out
// fields they have no opinion about.
type Expect struct {
	Hosts []map[string]string `json:"hosts"`
}

// Load reads one fixture from disk.
func Load(path string) (*Fixture, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixture
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("fixture %s: %w", filepath.Base(path), err)
	}
	if f.Name == "" {
		f.Name = strings.TrimSuffix(filepath.Base(path), ".json")
	}
	return &f, nil
}

// LoadDir reads every .json fixture in a directory, sorted by name so failures
// report in a stable order.
func LoadDir(dir string) ([]*Fixture, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	out := make([]*Fixture, 0, len(paths))
	for _, p := range paths {
		f, err := Load(p)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// Save writes a fixture as indented JSON, which keeps corpus diffs reviewable.
func Save(path string, f *Fixture) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Replay converts the fixture's relative observations into real ones anchored at
// t0, ready to be written through an ordinary Sink.
func (f *Fixture) Replay(t0 time.Time) []observation.Observation {
	out := make([]observation.Observation, 0, len(f.Observations))
	for _, o := range f.Observations {
		out = append(out, observation.Observation{
			ObservedAt:  t0.Add(time.Duration(o.OffsetSeconds) * time.Second),
			Source:      observation.Source(o.Source),
			CollectorID: "fixture",
			SubjectType: observation.SubjectType(o.SubjectType),
			Subject:     o.Subject,
			Attribute:   observation.Attribute(o.Attribute),
			Value:       o.Value,
			Confidence:  o.Confidence,
		})
	}
	return out
}

// FromObservations builds a fixture from a live log slice, converting absolute
// timestamps to offsets from the earliest observation.
func FromObservations(name string, obs []observation.Observation) *Fixture {
	f := &Fixture{Name: name, CapturedAt: time.Now().UTC().Format("2006-01-02")}
	if len(obs) == 0 {
		return f
	}
	sorted := append([]observation.Observation(nil), obs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ObservedAt.Before(sorted[j].ObservedAt) })
	t0 := sorted[0].ObservedAt
	for _, o := range sorted {
		f.Observations = append(f.Observations, Observation{
			OffsetSeconds: int(o.ObservedAt.Sub(t0).Seconds()),
			Source:        string(o.Source),
			SubjectType:   string(o.SubjectType),
			Subject:       o.Subject,
			Attribute:     string(o.Attribute),
			Value:         o.Value,
			Confidence:    o.Confidence,
		})
	}
	return f
}
