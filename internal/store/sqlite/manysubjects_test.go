package sqlite

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// A subject list longer than SQLite takes bound parameters (32766) reads
// and filters as a short one does (2.1.1 item 6). A viewer with about 8000
// hidden devices passes four subjects each (MAC, mac: key, address, ip: key)
// to every read; one bound parameter per subject failed those reads.
func TestSubjectListsPastTheParameterLimit(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rec := func(subject string, attr observation.Attribute, value string) observation.Observation {
		return observation.Observation{ObservedAt: now, Source: observation.SourcePassiveDHCP, CollectorID: "c1",
			SubjectType: observation.SubjectMAC, Subject: subject, Attribute: attr, Value: value, Confidence: 80}
	}
	const hiddenMAC, shownMAC = "02:00:00:00:30:01", "02:00:00:00:30:02"
	if err := st.AppendBatch(ctx, []observation.Observation{
		rec(hiddenMAC, observation.AttrHostname, "synthetic-hidden"),
		rec(shownMAC, observation.AttrHostname, "synthetic-shown"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendEvents(ctx, []entity.Event{
		{Kind: "new_device", StableID: "mac:" + hiddenMAC, Message: "hidden"},
		{Kind: "new_device", StableID: "mac:" + shownMAC, Message: "shown"},
	}); err != nil {
		t.Fatal(err)
	}

	// 40,000 subjects, the hidden device's among them.
	subjects := make([]string, 0, 40000)
	for i := 0; len(subjects) < 39998; i++ {
		subjects = append(subjects, fmt.Sprintf("02:00:01:%02x:%02x:%02x", i>>16&0xff, i>>8&0xff, i&0xff), fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff))
	}
	subjects = append(subjects, hiddenMAC, "mac:"+hiddenMAC)

	names, err := st.HostnamesFor(ctx, subjects)
	if err != nil || len(names) != 1 || names[0] != "synthetic-hidden" {
		t.Errorf("HostnamesFor = %v, %v; want [synthetic-hidden]", names, err)
	}
	obs, err := st.ForSubjects(ctx, subjects)
	if err != nil || len(obs) != 1 || obs[0].Subject != hiddenMAC {
		t.Errorf("ForSubjects = %d rows, %v; want the hidden device's one", len(obs), err)
	}
	cols, err := st.CollectorsForSubjects(ctx, subjects, now.Add(-time.Minute))
	if err != nil || len(cols) != 1 || cols[0] != "c1" {
		t.Errorf("CollectorsForSubjects = %v, %v", cols, err)
	}
	page, total, err := st.QueryObservations(ctx, store.ObservationFilter{ExcludeSubjects: subjects})
	if err != nil || total != 1 || len(page) != 1 || page[0].Subject != shownMAC {
		t.Errorf("QueryObservations = %d rows (total %d), %v; want only the shown device", len(page), total, err)
	}
	if _, _, err := st.ObservationFacets(ctx, subjects); err != nil {
		t.Errorf("ObservationFacets: %v", err)
	}
	evs, err := st.ListEvents(ctx, entity.EventFilter{ExcludeStableIDs: subjects, HideHiddenExclusions: true})
	if err != nil || len(evs) != 1 || evs[0].Message != "shown" {
		t.Errorf("ListEvents = %v, %v; want only the shown device's event", evs, err)
	}
	sum, err := st.SummarizeEvents(ctx, entity.EventSummaryFilter{ExcludeStableIDs: subjects, HideHiddenExclusions: true, PerGroup: 5})
	if err != nil || len(sum.Events) != 1 || sum.Events[0].Message != "shown" {
		t.Errorf("SummarizeEvents = %v, %v; want only the shown device's event", sum.Events, err)
	}
	if n, err := st.ForgetSubjects(ctx, "", subjects); err != nil || n != 1 {
		t.Errorf("ForgetSubjects removed %d, %v; want 1", n, err)
	}
}

// The JSON list still reads by the subject index, so a large hidden set does
// not turn a host's provenance read into a scan of the log.
func TestSubjectListUsesTheSubjectIndex(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.db.QueryContext(ctx, `EXPLAIN QUERY PLAN SELECT id FROM observations WHERE subject IN (SELECT value FROM json_each(?))`, jsonList([]string{"a", "b"}))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if p := strings.Join(plan, "; "); !strings.Contains(p, "USING INDEX") && !strings.Contains(p, "USING COVERING INDEX") {
		t.Errorf("subject list does not use an index: %s", p)
	}
}
