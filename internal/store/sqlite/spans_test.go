package sqlite

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// The raw log's span filter takes any number of spans (2.0 B2 follow-up):
// with one clause per span, about a thousand of them passed SQLite's
// expression depth and the read failed. The rows inside a span are left out
// of the page and of the total alike.
func TestObservationsTakeManySpans(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	const ip = "192.0.2.5"
	var batch []observation.Observation
	for i := 0; i < 100; i++ {
		batch = append(batch, observation.Observation{
			ObservedAt: t0.Add(time.Duration(i) * time.Hour), Source: observation.SourceActiveRDNS, CollectorID: "test",
			SubjectType: observation.SubjectIPv4, Subject: ip, Attribute: observation.AttrHostname,
			Value: fmt.Sprintf("name-%d", i), Confidence: 80,
		})
	}
	if err := st.AppendBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	// 5000 spans: the first 40 hours of the address, a minute apart, and many
	// on other addresses; a span with no start covers the first row.
	spans := map[string][]entity.Span{ip: {{To: t0.Add(time.Minute)}}}
	for i := 0; i < 2400; i++ {
		at := t0.Add(time.Duration(i) * time.Minute)
		spans[ip] = append(spans[ip], entity.Span{From: at, To: at.Add(time.Minute)})
	}
	for i := 0; len(spans[ip])+i < 5000; i++ {
		other := fmt.Sprintf("192.0.2.%d", 10+i%200)
		spans[other] = append(spans[other], entity.Span{From: t0, To: t0.Add(1000 * time.Hour)})
	}
	n := 0
	for _, s := range spans {
		n += len(s)
	}
	if n != 5000 {
		t.Fatalf("built %d spans, want 5000", n)
	}
	seen := map[string]bool{}
	for offset := 0; offset < 100; offset += 25 {
		rows, total, err := st.QueryObservations(ctx, store.ObservationFilter{Limit: 25, Offset: offset, ExcludeSpans: spans})
		if err != nil {
			t.Fatalf("query with 5000 spans: %v", err)
		}
		if total != 60 {
			t.Fatalf("total = %d, want 60 (rows 40 to 99)", total)
		}
		for _, o := range rows {
			if o.ObservedAt.Before(t0.Add(40 * time.Hour)) {
				t.Errorf("row at %v is inside a span", o.ObservedAt)
			}
			if seen[o.Value] {
				t.Errorf("%s on two pages", o.Value)
			}
			seen[o.Value] = true
		}
	}
	if len(seen) != 60 {
		t.Errorf("pages held %d rows, want 60", len(seen))
	}
}
