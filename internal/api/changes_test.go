package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/entity"
)

// Tests for the changes summary (2.0 U4). Data is synthetic: RFC 5737
// addresses, RFC 7042 MACs, made-up names.

func (h *exclusionHarness) summary(tok, query string) (changeSummary, string) {
	h.t.Helper()
	code, out := h.do(tok, "GET", "/api/v1/events/summary"+query, nil)
	if code != http.StatusOK {
		h.t.Fatalf("summary%s → %d %s", query, code, out)
	}
	var s changeSummary
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		h.t.Fatal(err)
	}
	return s, out
}

func groupNamed(s changeSummary, name string) *changeGroup {
	for i := range s.Groups {
		if s.Groups[i].Group == name {
			return &s.Groups[i]
		}
	}
	return nil
}

func (h *exclusionHarness) appendEvents(evs ...entity.Event) {
	h.t.Helper()
	if err := h.st.AppendEvents(context.Background(), evs); err != nil {
		h.t.Fatal(err)
	}
}

// sessionClient signs a new user of the given role in and returns a function
// that sends a request with its cookie.
func (h *exclusionHarness) sessionClient(name string, role account.Role) func(method, path string, body any) (int, string) {
	h.t.Helper()
	ctx := context.Background()
	if n, _ := h.st.CountUsers(ctx); n == 0 {
		if err := h.accounts.CreateFirstAdmin(ctx, "benchadmin", "correct-horse-battery-1"); err != nil {
			h.t.Fatal(err)
		}
	}
	if err := h.accounts.CreateUser(ctx, "benchadmin", name, "correct-horse-battery-2", role); err != nil {
		h.t.Fatal(err)
	}
	c := loginClient(h.t, h.url, name, "correct-horse-battery-2")
	return func(method, path string, body any) (int, string) {
		h.t.Helper()
		var rdr io.Reader = http.NoBody
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, h.url+path, rdr)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			h.t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
}

// Events land in their groups; devices reported gone together when a
// collector hold ended read as one item with a count, not one per device;
// a device's current name and address come with its events.
func TestChangesSummaryGroups(t *testing.T) {
	h := newExclusionHarness(t)
	now := time.Now().UTC()
	h.appendEvents(entity.Event{Kind: entity.EventNewDevice, StableID: "mac:" + exMACb, Message: "new"})
	h.appendEvents(
		entity.Event{Kind: entity.EventOffline, StableID: "mac:00:00:5e:00:53:a1", At: now.Add(-40 * time.Hour), Cause: entity.EventCauseHeld},
		entity.Event{Kind: entity.EventOffline, StableID: "mac:00:00:5e:00:53:a2", At: now.Add(-41 * time.Hour), Cause: entity.EventCauseHeld},
		entity.Event{Kind: entity.EventOffline, StableID: "mac:00:00:5e:00:53:a3", At: now.Add(-42 * time.Hour), Cause: entity.EventCauseHeld},
		entity.Event{Kind: entity.EventCollectorAccepted, Target: "unifi", New: "3"},
	)
	h.appendEvents(
		entity.Event{Kind: entity.EventOffline, StableID: "mac:00:00:5e:00:53:a4"},
		entity.Event{Kind: entity.EventKindChanged, StableID: "mac:" + exMACb, Old: "printer", New: "camera"},
		entity.Event{Kind: entity.EventNameChanged, StableID: "mac:" + exMACb, Old: "", New: "Hall camera"},
		entity.Event{Kind: entity.EventCollectorCollapsed, Target: "unifi", Old: "50", New: "3"},
	)

	s, _ := h.summary(h.operator, "?since=24h")
	if s.Window.Basis != "time" || s.Total != 9 {
		t.Fatalf("window %+v total %d, want time and 9", s.Window, s.Total)
	}
	var order []string
	for _, g := range s.Groups {
		order = append(order, g.Group)
	}
	if got := strings.Join(order, ","); got != "appeared,left,changed,collectors" {
		t.Errorf("groups %s, want appeared,left,changed,collectors", got)
	}

	app := groupNamed(s, "appeared")
	if app == nil || app.Count != 1 || len(app.Items) != 1 {
		t.Fatalf("appeared = %+v", app)
	}
	if d := app.Items[0].Device; d == nil || d.IP != exIPb || d.StableID != "mac:"+exMACb {
		t.Errorf("appeared device = %+v, want the current address %s", d, exIPb)
	}

	left := groupNamed(s, "left")
	if left.Count != 4 || left.Kinds[entity.EventOffline] != 4 || len(left.Items) != 2 || left.More != 0 {
		t.Fatalf("left = %+v, want 4 events as one batch and one single item", left)
	}
	var batch, single *changeItem
	for i := range left.Items {
		if left.Items[i].Count > 0 {
			batch = &left.Items[i]
		} else {
			single = &left.Items[i]
		}
	}
	if batch == nil || single == nil {
		t.Fatalf("left items %+v, want a batch and a single", left.Items)
	}
	if batch.Cause != entity.EventCauseHeld || batch.Count != 3 || len(batch.Members) != 3 {
		t.Errorf("batch = %+v, want 3 held members", batch)
	}
	if want := now.Add(-42 * time.Hour); batch.At.Sub(want).Abs() > time.Second {
		t.Errorf("batch at %v, want when its first member left (%v)", batch.At, want)
	}

	if ch := groupNamed(s, "changed"); ch.Count != 2 || ch.Kinds[entity.EventKindChanged] != 1 || ch.Kinds[entity.EventNameChanged] != 1 {
		t.Errorf("changed = %+v", ch)
	}
	if co := groupNamed(s, "collectors"); co.Count != 2 || co.Items[0].Target != "unifi" {
		t.Errorf("collectors = %+v", co)
	}

	// Counts only: no single items, the batch still says what it is.
	c, _ := h.summary(h.operator, "?since=24h&limit=0")
	if c.Total != 9 {
		t.Errorf("counts-only total %d", c.Total)
	}
	l0 := groupNamed(c, "left")
	if len(l0.Items) != 1 || l0.Items[0].Count != 3 || len(l0.Items[0].Members) != 0 || l0.More != 1 {
		t.Errorf("counts-only left = %+v, want the batch alone and one more", l0)
	}

	// Paging: the batch's members, then the single departures.
	code, out := h.do(h.operator, "GET", "/api/v1/events/summary?since=24h&group=left&cause=held&batch="+batch.Batch+"&limit=2", nil)
	var page struct {
		Items []changeItem `json:"items"`
		More  bool         `json:"more"`
	}
	_ = json.Unmarshal([]byte(out), &page)
	if code != 200 || len(page.Items) != 2 || !page.More {
		t.Errorf("batch page → %d %+v, want 2 and more", code, page)
	}
	code, out = h.do(h.operator, "GET", "/api/v1/events/summary?since=24h&group=left&offset=0", nil)
	_ = json.Unmarshal([]byte(out), &page)
	if code != 200 || len(page.Items) != 1 || page.Items[0].StableID != "mac:00:00:5e:00:53:a4" || page.More {
		t.Errorf("single page → %d %+v", code, page)
	}
	if code, _ := h.do(h.operator, "GET", "/api/v1/events/summary?group=nonsense", nil); code != http.StatusBadRequest {
		t.Errorf("unknown group → %d, want 400", code)
	}
	for _, bad := range []string{"yesterday", "-5d", "0h", "xd"} {
		if code, _ := h.do(h.operator, "GET", "/api/v1/events/summary?since="+bad, nil); code != http.StatusBadRequest {
			t.Errorf("since=%s → %d, want 400", bad, code)
		}
	}
	if code, _ := h.do(h.operator, "GET", "/api/v1/events/summary?limit=-1", nil); code != http.StatusBadRequest {
		t.Errorf("limit=-1 → %d, want 400", code)
	}
}

// "Since you last looked" is per user and server-side. A first visit sees
// the last seven days; looking moves the mark only when the user marks it;
// a departure reported late, with an earlier time, still counts as new; the
// mark never moves backward or past the newest event; a token has none.
func TestChangesSinceLastLooked(t *testing.T) {
	h := newExclusionHarness(t)
	now := time.Now().UTC()
	h.appendEvents(entity.Event{Kind: entity.EventNewDevice, StableID: "mac:00:00:5e:00:53:b0", RecordedAt: now.Add(-10 * 24 * time.Hour)})
	h.appendEvents(entity.Event{Kind: entity.EventNewDevice, StableID: "mac:00:00:5e:00:53:b1", RecordedAt: now.Add(-2 * 24 * time.Hour)})

	alice := h.sessionClient("benchalice", account.RoleViewer)
	bob := h.sessionClient("benchbob", account.RoleOperator)
	get := func(do func(string, string, any) (int, string), q string) changeSummary {
		t.Helper()
		code, out := do("GET", "/api/v1/events/summary"+q, nil)
		if code != 200 {
			t.Fatalf("summary → %d %s", code, out)
		}
		var s changeSummary
		_ = json.Unmarshal([]byte(out), &s)
		return s
	}
	mark := func(do func(string, string, any) (int, string), cursor int64) (int, int64) {
		t.Helper()
		code, out := do("POST", "/api/v1/events/summary/seen", map[string]any{"cursor": cursor})
		var r struct {
			Cursor int64 `json:"cursor"`
		}
		_ = json.Unmarshal([]byte(out), &r)
		return code, r.Cursor
	}

	first := get(alice, "")
	if first.Window.Basis != "first_visit" || first.LastLooked != nil || first.Total != 1 {
		t.Fatalf("first visit = %+v, want the last 7 days (1 event)", first)
	}
	if d := now.Add(-firstVisitWindow).Sub(first.Window.Since).Abs(); d > time.Minute {
		t.Errorf("first visit since %v", first.Window.Since)
	}
	// Reading the summary is not looking: still a first visit.
	if again := get(alice, "?since=last"); again.Window.Basis != "first_visit" {
		t.Errorf("a read moved the mark: %+v", again.Window)
	}

	if code, c := mark(alice, first.Cursor); code != 200 || c != first.Cursor {
		t.Fatalf("mark → %d %d", code, c)
	}
	seen := get(alice, "")
	if seen.Window.Basis != "last_looked" || seen.LastLooked == nil || seen.Total != 0 || len(seen.Groups) != 0 {
		t.Fatalf("after looking = %+v, want nothing new", seen)
	}
	// Bob has his own mark.
	if b := get(bob, ""); b.Window.Basis != "first_visit" {
		t.Errorf("bob's window %+v; one user's look moved another's", b.Window)
	}

	// A departure reported late: it happened before Alice looked, but was
	// recorded after, so it is new to her.
	h.appendEvents(entity.Event{Kind: entity.EventOffline, StableID: "mac:00:00:5e:00:53:b1", At: now.Add(-3 * 24 * time.Hour), Cause: entity.EventCauseHeld})
	late := get(alice, "")
	if late.Total != 1 || groupNamed(late, "left") == nil {
		t.Fatalf("late report = %+v, want it as new", late)
	}

	// Pages of that summary stay put after she marks it seen.
	if code, _ := mark(alice, late.Cursor); code != 200 {
		t.Fatal("mark failed")
	}
	b := groupNamed(late, "left").Items[0]
	code, out := alice("GET", "/api/v1/events/summary?group=left&cause="+b.Cause+"&batch="+b.Batch+"&after="+strconv.FormatInt(late.Window.AfterID, 10), nil)
	if code != 200 || !strings.Contains(out, "00:00:5e:00:53:b1") {
		t.Errorf("page after marking → %d %s, want the late departure", code, out)
	}
	if code, _ := alice("GET", "/api/v1/events/summary?after=1", nil); code != http.StatusBadRequest {
		t.Errorf("after without group → %d, want 400", code)
	}
	if again := get(alice, "?since=30d"); again.LastLooked == nil {
		t.Error("a time window does not say where the user last looked")
	}

	// Never backward, never past the newest event.
	if _, c := mark(alice, 1); c != late.Cursor {
		t.Errorf("mark moved backward to %d", c)
	}
	if _, c := mark(alice, 1<<40); c != late.Cursor {
		t.Errorf("mark %d, want clamped to the newest event %d", c, late.Cursor)
	}
	if code, _ := alice("POST", "/api/v1/events/summary/seen", map[string]any{}); code != http.StatusBadRequest {
		t.Errorf("mark without a cursor → %d, want 400", code)
	}
	if code, _ := alice("POST", "/api/v1/events/summary/seen", map[string]any{"cursor": 1, "extra": true}); code != http.StatusBadRequest {
		t.Errorf("mark with an unknown field → %d, want 400", code)
	}

	// A token has no account behind it: no mark, and a first-visit window.
	if code, _ := h.do(h.viewer, "POST", "/api/v1/events/summary/seen", map[string]any{"cursor": 1}); code != http.StatusForbidden {
		t.Errorf("token mark → %d, want 403", code)
	}
	if s, _ := h.summary(h.viewer, ""); s.Window.Basis != "first_visit" {
		t.Errorf("token window %+v", s.Window)
	}
}

// A viewer is told nothing about hidden devices: not their events, not the
// exclusion that hides them, not a count that includes them, and not a
// cursor that moved because of them. An operator still sees the exclusion.
func TestChangesHideHiddenDevicesFromViewers(t *testing.T) {
	h := newExclusionHarness(t)
	const reason = "zzbenchhidden"
	if code, _ := h.create(h.operator, map[string]any{"target": exMACa, "reach": "hidden", "reason": reason}); code != http.StatusCreated {
		t.Fatalf("create → %d", code)
	}
	h.appendEvents(entity.Event{Kind: entity.EventNewDevice, StableID: "mac:" + exMACb})
	h.appendEvents(
		entity.Event{Kind: entity.EventNewDevice, StableID: "mac:" + exMACa, Message: "new " + exIPa},
		entity.Event{Kind: entity.EventKindChanged, StableID: "mac:" + exMACa, Old: "phone", New: "zzbenchkind"},
	)
	visible := int64(2) // the exclusion event is 1, exMACb's arrival 2

	alice := h.sessionClient("benchalice", account.RoleViewer)
	for _, q := range []string{"?since=24h", "?since=24h&include_hidden=true", "?since=24h&limit=0", "",
		"?since=24h&group=changed", "?since=24h&group=kept_out", "?since=24h&group=appeared"} {
		code, tokBody := h.do(h.viewer, "GET", "/api/v1/events/summary"+q, nil)
		code2, cookieBody := alice("GET", "/api/v1/events/summary"+q, nil)
		if code != 200 || code2 != 200 {
			t.Fatalf("viewer %s → %d/%d", q, code, code2)
		}
		for mode, body := range map[string]string{"token": tokBody, "session": cookieBody} {
			low := strings.ToLower(body)
			leaks := []string{exMACa, exIPa, reason, "zzbenchkind"}
			if !strings.Contains(q, "group=") { // a page names the group it was asked for
				leaks = append(leaks, "kept_out", "changed")
			} else if strings.Contains(body, `"items":[{`) && !strings.Contains(q, "appeared") {
				t.Errorf("viewer %s %s has items: %s", mode, q, body)
			}
			for _, leak := range leaks {
				if strings.Contains(low, leak) {
					t.Errorf("viewer %s %s mentions %q: %s", mode, q, leak, body)
				}
			}
			var s changeSummary
			_ = json.Unmarshal([]byte(body), &s)
			if !strings.Contains(q, "group=") && (s.Total != 1 || s.Cursor != visible) {
				t.Errorf("viewer %s %s total %d cursor %d, want 1 and %d", mode, q, s.Total, s.Cursor, visible)
			}
		}
	}
	// The plain history agrees.
	if _, out := h.do(h.viewer, "GET", "/api/v1/events", nil); strings.Contains(out, exMACa) || strings.Contains(out, reason) {
		t.Errorf("viewer /events names the hidden device: %s", out)
	}
	// Marking past the hidden events stores only what the viewer could see.
	if code, out := alice("POST", "/api/v1/events/summary/seen", map[string]any{"cursor": 99}); code != 200 || !strings.Contains(out, `"cursor":`+strconv.FormatInt(visible, 10)) {
		t.Errorf("viewer mark → %d %s, want the cursor clamped to %d", code, out, visible)
	}

	op, _ := h.summary(h.operator, "?since=24h")
	ko := groupNamed(op, "kept_out")
	if ko == nil || ko.Count != 1 || ko.Items[0].Target != exMACa || ko.Items[0].New != "hidden" {
		t.Errorf("operator kept_out = %+v, want the hidden exclusion", ko)
	}
}

// A large window stays bounded: counts are exact, items are capped per
// group, and the limit is capped too.
func TestChangesLargeWindowIsBounded(t *testing.T) {
	h := newExclusionHarness(t)
	var evs []entity.Event
	for i := range 6000 {
		kind := entity.EventNewDevice
		if i%3 == 0 {
			kind = entity.EventOffline
		}
		evs = append(evs, entity.Event{Kind: kind, StableID: fmt.Sprintf("mac:00:00:5e:00:53:%02x", i%256)})
	}
	h.appendEvents(evs...)
	s, body := h.summary(h.operator, "?since=30d")
	if s.Total != 6000 {
		t.Fatalf("total %d, want 6000", s.Total)
	}
	app := groupNamed(s, "appeared")
	if app.Count != 4000 || len(app.Items) != defaultPerGroup || app.More != 4000-defaultPerGroup {
		t.Errorf("appeared count %d items %d more %d", app.Count, len(app.Items), app.More)
	}
	if len(body) > 64<<10 {
		t.Errorf("summary is %d bytes for a large window", len(body))
	}
	big, _ := h.summary(h.operator, "?since=30d&limit=5000")
	if n := len(groupNamed(big, "appeared").Items); n != maxPerGroup {
		t.Errorf("limit=5000 returned %d items, want the cap %d", n, maxPerGroup)
	}
}

// Expired exclusions are read from the exclusions, not the history: an
// expiry is time passing. Hidden ones are not shown to a viewer.
func TestChangesExpiredExclusions(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	past := time.Now().UTC().Add(-time.Hour)
	for _, e := range []entity.Exclusion{
		{Target: "198.51.100.7", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginOperator, CreatedAt: past.Add(-time.Hour), ExpiresAt: &past},
		{Target: "198.51.100.8", Kind: entity.TargetIP, Reach: entity.ReachHidden, Origin: entity.OriginOperator, CreatedAt: past.Add(-time.Hour), ExpiresAt: &past},
	} {
		if _, err := h.st.AddExclusion(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	op, _ := h.summary(h.operator, "?since=24h")
	if ko := groupNamed(op, "kept_out"); ko == nil || ko.Kinds[eventExclusionExpired] != 2 || ko.Kinds[entity.EventExclusionAdded] != 2 {
		t.Errorf("operator kept_out = %+v, want 2 added and 2 expired", ko)
	}
	v, body := h.summary(h.viewer, "?since=24h")
	if ko := groupNamed(v, "kept_out"); ko == nil || ko.Kinds[eventExclusionExpired] != 1 || ko.Kinds[entity.EventExclusionAdded] != 1 || strings.Contains(body, "198.51.100.8") {
		t.Errorf("viewer kept_out = %+v, want the hidden one left out", ko)
	}
}
