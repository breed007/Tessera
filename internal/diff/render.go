package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// WriteJSON writes the report as indented JSON with a trailing newline.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes the report for a person reading it host by host: a summary
// line, then one section per kind of difference, hosts in key order, and under
// each host one line per changed field as "old -> new" with what decided each
// side.
func WriteText(w io.Writer, r Report) error {
	var b strings.Builder
	baseline := "stored entities"
	if r.Baseline == "against" {
		baseline = "the other build's replay"
	}
	fmt.Fprintf(&b, "tessera diff: %s vs this build's replay of %d observations (clock pinned to %s)\n",
		baseline, r.Observations, r.Now.UTC().Format(time.RFC3339))
	th := r.Thresholds
	fmt.Fprintf(&b, "thresholds: confidence half-life %s, stale after %s, free after %s (from %s)\n",
		seconds(th.ConfidenceHalfLifeSeconds), seconds(th.StaleAfterSeconds), seconds(th.FreeAfterSeconds), r.ThresholdsFrom)
	fmt.Fprintf(&b, "hosts: %d before, %d after\n", r.HostsBefore, r.HostsAfter)
	if len(r.NotCompared) > 0 {
		fmt.Fprintf(&b, "not compared (the baseline has no record of them): %s\n", strings.Join(r.NotCompared, ", "))
	}
	if r.Empty() {
		b.WriteString("no differences\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	fmt.Fprintf(&b, "%d changed, %d re-keyed, %d appeared, %d disappeared\n",
		r.Summary.Changed, r.Summary.Rekeyed, r.Summary.Appeared, r.Summary.Disappeared)

	if len(r.Changed) > 0 {
		fmt.Fprintf(&b, "\n== changed (%d) ==\n", len(r.Changed))
		for _, c := range r.Changed {
			fmt.Fprintf(&b, "\n%s\n", c.Key)
			writeChanges(&b, c.Changes)
		}
	}
	if len(r.Rekeyed) > 0 {
		fmt.Fprintf(&b, "\n== re-keyed (%d) ==\n", len(r.Rekeyed))
		for _, k := range r.Rekeyed {
			fmt.Fprintf(&b, "\n%s -> %s  (same %s %s)\n", k.OldKey, k.NewKey, k.MatchedBy, k.Match)
			if len(k.Changes) == 0 {
				b.WriteString("  no field changes\n")
			}
			writeChanges(&b, k.Changes)
		}
	}
	if len(r.Appeared) > 0 {
		fmt.Fprintf(&b, "\n== appeared (%d) ==\n", len(r.Appeared))
		for _, h := range r.Appeared {
			writeHost(&b, h)
		}
	}
	if len(r.Disappeared) > 0 {
		fmt.Fprintf(&b, "\n== disappeared (%d) ==\n", len(r.Disappeared))
		for _, h := range r.Disappeared {
			writeHost(&b, h)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeChanges(b *strings.Builder, cs []Change) {
	for _, c := range cs {
		if c.Field == FieldConfidence { // a number, not a string value
			fmt.Fprintf(b, "  %-13s %s -> %s\n", c.Field+":", c.Old, c.New)
			continue
		}
		fmt.Fprintf(b, "  %-13s %s -> %s\n", c.Field+":",
			side(c.Old, c.OldBy, c.OldRules), side(c.New, c.NewBy, c.NewRules))
	}
}

func writeHost(b *strings.Builder, h Host) {
	fmt.Fprintf(b, "\n%s\n", h.Key)
	fmt.Fprintf(b, "  %-13s %s\n", "device_class:", side(h.DeviceClass, h.DeviceClassBy, h.DeviceClassRules))
	fmt.Fprintf(b, "  %-13s %s\n", "os:", side(h.OS, h.OSBy, h.OSRules))
	for _, f := range [][2]string{
		{"os_version:", h.OSVersion},
		{"model:", h.Model},
		{"display_name:", h.DisplayName},
	} {
		if f[1] != "" {
			fmt.Fprintf(b, "  %-13s %q\n", f[0], f[1])
		}
	}
	fmt.Fprintf(b, "  %-13s %d\n", "confidence:", h.Confidence)
}

// side renders one value with what decided it: `"NAS" (inferred: port:nfs-dsm)`.
// Values are quoted so an empty one reads as "" rather than as nothing.
func side(v, by string, rules []string) string {
	s := fmt.Sprintf("%q", v)
	switch {
	case by != "" && len(rules) > 0:
		s += fmt.Sprintf(" (%s: %s)", by, strings.Join(rules, ", "))
	case by != "":
		s += fmt.Sprintf(" (%s)", by)
	}
	return s
}

func seconds(n int64) string { return (time.Duration(n) * time.Second).String() }
