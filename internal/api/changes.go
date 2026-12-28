package api

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
)

// The changes view and the top bar's "since you last looked" sentence
// (2.0 U4, docs/design-2.0.md §5 and §7).
//
//	GET  /api/v1/events/summary?since=last|<RFC 3339>|<24h, 7d…>&limit=<per group>
//	GET  /api/v1/events/summary?…&group=<name>&offset=<n>[&cause=…&batch=…]
//	POST /api/v1/events/summary/seen {"cursor": <id>}
//
// "Since you last looked" is kept per user on the server: the newest event
// id the user was shown in the changes view, and when. It moves only when
// the user opens the changes view (the UI posts the cursor it showed), not
// on every page load. A user who has never looked sees the last
// firstVisitWindow; so does a caller with no account (an API token).

const (
	firstVisitWindow    = 7 * 24 * time.Hour
	defaultPerGroup     = 20
	maxPerGroup         = 200
	expiredExclusionCap = 200
)

// changeGroups are the groups of the summary, in the order the changes view
// shows them, with the event kinds each holds.
var changeGroups = []struct {
	name  string
	kinds []string
}{
	{"appeared", []string{entity.EventNewDevice}},
	{"left", []string{entity.EventOffline}},
	{"returned", []string{entity.EventOnline}},
	{"changed", []string{entity.EventKindChanged, entity.EventModelChanged, entity.EventOSChanged, entity.EventNameChanged}},
	{"moved", []string{entity.EventIPChanged}},
	{"disagree", []string{entity.EventConflict}},
	{"findings", []string{entity.EventRiskyService}},
	{"collectors", []string{entity.EventCollectorCollapsed, entity.EventCollectorUnreachable, entity.EventCollectorPartial,
		entity.EventCollectorRecovered, entity.EventCollectorAccepted, entity.EventCollectorFlapping, entity.EventCollectorSteady}},
	{"kept_out", []string{entity.EventExclusionAdded, entity.EventExclusionRemoved, entity.EventExclusionApproved,
		entity.EventExclusionEnded, entity.EventExclusionRenewed, eventExclusionExpired}},
}

// eventExclusionExpired is not stored: an expiry is a time passing, not an
// action, so the summary reads it from the exclusions themselves.
const eventExclusionExpired = "exclusion_expired"

func groupOf(kind string) string {
	for _, g := range changeGroups {
		for _, k := range g.kinds {
			if k == kind {
				return g.name
			}
		}
	}
	return ""
}

func groupKinds(name string) []string {
	for _, g := range changeGroups {
		if g.name == name {
			return g.kinds
		}
	}
	return nil
}

// changeDevice is what the changes view shows of the device an item is
// about, as it is now. It is absent when the device is gone or the reader
// may not see it.
type changeDevice struct {
	StableID    string `json:"stable_id"`
	Name        string `json:"name,omitempty"`
	IP          string `json:"ip,omitempty"`
	DeviceClass string `json:"device_class,omitempty"`
	Model       string `json:"model,omitempty"`
	Vendor      string `json:"vendor,omitempty"`
	Family      string `json:"family"`
	Online      bool   `json:"online"`
}

type changeItem struct {
	ID         int64         `json:"id,omitempty"`
	Kind       string        `json:"kind"`
	At         time.Time     `json:"at"`
	RecordedAt time.Time     `json:"recorded_at"`
	StableID   string        `json:"stable_id,omitempty"`
	Old        string        `json:"old,omitempty"`
	New        string        `json:"new,omitempty"`
	Target     string        `json:"target,omitempty"`
	Message    string        `json:"message,omitempty"`
	Device     *changeDevice `json:"device,omitempty"`
	// A batch of events reported together (a collapse hold ending, a
	// catch-up run) is one item: Cause and Batch name it, Count is how many
	// events it holds and Members the newest of them.
	Cause   string       `json:"cause,omitempty"`
	Batch   string       `json:"batch,omitempty"`
	Count   int          `json:"count,omitempty"`
	Members []changeItem `json:"members,omitempty"`
}

type changeGroup struct {
	Group string         `json:"group"`
	Count int            `json:"count"` // events in the group, batches counted by their members
	Kinds map[string]int `json:"kinds"` // the count by kind
	Items []changeItem   `json:"items"`
	// More is how many single events the group holds beyond Items; a
	// batch's own remainder is its Count less its Members.
	More int `json:"more"`
	// Devices is how many distinct devices (or, for collectors and
	// exclusions, targets) the single events are about: what the top bar
	// counts, so one device that changed four times is "1 changed".
	Devices int `json:"devices"`
}

type changeWindow struct {
	// Basis says what "since" means: last_looked (since the user last
	// opened the changes view), first_visit (the user never has; the last
	// seven days), or time (a time or range the caller chose).
	Basis   string    `json:"basis"`
	Since   time.Time `json:"since"`
	AfterID int64     `json:"after_id,omitempty"`
}

type changeSummary struct {
	Window     changeWindow  `json:"window"`
	LastLooked *time.Time    `json:"last_looked,omitempty"`
	Cursor     int64         `json:"cursor"` // post this to /events/summary/seen after showing the summary
	Total      int           `json:"total"`
	Groups     []changeGroup `json:"groups"`
}

// parseSince reads a time or a range back from now: RFC 3339, a Go
// duration ("36h") or whole days ("7d").
func parseSince(v string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(v, "d"); ok {
		n, err := strconv.Atoi(days)
		// More days than a Duration holds would wrap to a date centuries
		// off and answer 200 for a range nobody asked for (2.0 B2).
		if err != nil || n > maxSinceDays {
			return time.Time{}, errBadSince
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(v); err != nil {
			return time.Time{}, errBadSince
		}
	}
	if d <= 0 {
		return time.Time{}, errBadSince
	}
	return now.Add(-d), nil
}

// maxSinceDays is the longest range in days a Duration can hold.
const maxSinceDays = int(math.MaxInt64 / int64(24*time.Hour))

var errBadSince = errors.New(`since must be "last", an RFC 3339 time, or a range such as 24h or 7d`)

// changesUser returns the signed-in user's id; ok is false for a caller with
// no account behind it.
func (s *Server) changesUser(r *http.Request) (int64, bool, error) {
	p, ok := principalFrom(r.Context())
	if !ok || !p.session || s.accounts == nil {
		return 0, false, nil
	}
	return s.accounts.UserID(r.Context(), p.username)
}

func (s *Server) handleEventsSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ctx, cancel := contextWithTimeout(r, 15*time.Second)
	defer cancel()
	now := time.Now().UTC()

	// Where the user last looked, whatever window they asked for, so the
	// view can tell whether showing this window means they have seen it all.
	var (
		lastLooked *time.Time
		seenID     int64
	)
	if uid, ok, err := s.changesUser(r); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if ok {
		id, at, found, err := s.store.ChangesSeen(ctx, uid)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if found {
			at = at.UTC()
			lastLooked, seenID = &at, id
		}
	}

	var win changeWindow
	since := strings.TrimSpace(q.Get("since"))
	switch {
	case q.Get("after") != "":
		// A page of a summary taken "since you last looked": the window is
		// fixed by the id the summary reported, so marking the view seen
		// in between does not empty the pages that follow.
		id, err := strconv.ParseInt(q.Get("after"), 10, 64)
		if err != nil || id < 0 || q.Get("group") == "" {
			writeErr(w, http.StatusBadRequest, "after takes the after_id a summary reported, with group")
			return
		}
		win = changeWindow{Basis: "last_looked", AfterID: id}
	case since == "" || since == "last":
		win = changeWindow{Basis: "first_visit", Since: now.Add(-firstVisitWindow)}
		if lastLooked != nil {
			win = changeWindow{Basis: "last_looked", Since: *lastLooked, AfterID: seenID}
		}
	default:
		t, err := parseSince(since, now)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		win = changeWindow{Basis: "time", Since: t.UTC()}
	}

	perGroup := defaultPerGroup
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "limit must be a number from 0 to 200")
			return
		}
		perGroup = min(n, maxPerGroup)
	}

	hidden, red, err := s.hiddenForEvents(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	f := entity.EventSummaryFilter{
		AfterID: win.AfterID, Since: win.Since,
		ExcludeStableIDs: setKeys(hidden), HideHiddenExclusions: !canSeeHidden(r),
		PerGroup: perGroup,
	}
	// The last look is an event id: everything recorded after it is new,
	// however late it was reported. With id 0 (the user looked before any
	// event existed) that is every event.
	if win.Basis == "last_looked" {
		f.Since = time.Time{}
	}

	snap, err := s.entitiesFor(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	devices := newDeviceIndex(snap)

	if g := q.Get("group"); g != "" {
		s.pageChanges(w, r, f, g, devices, red)
		return
	}

	sum, err := s.store.SummarizeEvents(ctx, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	expired, err := s.expiredExclusions(r, hidden, win.Since, now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	out := changeSummary{Window: win, LastLooked: lastLooked, Cursor: sum.MaxID, Groups: []changeGroup{}}
	if win.Basis == "last_looked" && out.Cursor < win.AfterID {
		out.Cursor = win.AfterID // never offer a cursor behind where the user already is
	}
	groups := map[string]*changeGroup{}
	group := func(name string) *changeGroup {
		g := groups[name]
		if g == nil {
			g = &changeGroup{Group: name, Kinds: map[string]int{}, Items: []changeItem{}}
			groups[name] = g
		}
		return g
	}
	batches := map[string]*changeItem{}
	batchKey := func(kind, cause, batch string) string { return kind + "\x1f" + cause + "\x1f" + batch }
	for _, c := range sum.Counts {
		name := groupOf(c.Kind)
		if name == "" {
			continue
		}
		g := group(name)
		g.Count += c.Count
		g.Kinds[c.Kind] += c.Count
		if c.Cause == "" {
			g.More += c.Count
			continue
		}
		rec, _ := time.Parse(time.RFC3339Nano, c.Batch)
		batches[batchKey(c.Kind, c.Cause, c.Batch)] = &changeItem{Kind: c.Kind, Cause: c.Cause, Batch: c.Batch, Count: c.Count,
			At: rec, RecordedAt: rec, Members: []changeItem{}}
	}
	subjects := map[string]map[string]bool{}
	for _, e := range sum.Subjects {
		name := groupOf(e.Kind)
		if name == "" {
			continue
		}
		if subjects[name] == nil {
			subjects[name] = map[string]bool{}
		}
		if !subjects[name][e.Subject] {
			subjects[name][e.Subject] = true
			group(name).Devices++
		}
	}
	for _, e := range sum.Events {
		name := groupOf(e.Kind)
		if name == "" {
			continue
		}
		it := devices.item(red.event(eventFor(r, e)))
		if e.Cause != "" {
			if b := batches[batchKey(e.Kind, e.Cause, sqliteTime(e.RecordedAt))]; b != nil {
				b.Members = append(b.Members, it)
				if it.At.Before(b.At) {
					b.At = it.At // the batch happened when its first member did
				}
			}
			continue
		}
		g := group(name)
		g.Items = append(g.Items, it)
		g.More--
	}
	for _, b := range batches {
		g := group(groupOf(b.Kind))
		g.Items = append(g.Items, *b)
	}
	if len(expired) > 0 {
		g := group("kept_out")
		g.Count += len(expired)
		g.Kinds[eventExclusionExpired] += len(expired)
		if perGroup > 0 {
			g.Items = append(g.Items, expired...)
		}
	}

	for _, def := range changeGroups {
		g := groups[def.name]
		if g == nil {
			continue
		}
		sort.SliceStable(g.Items, func(i, j int) bool { return g.Items[i].RecordedAt.After(g.Items[j].RecordedAt) })
		// Several kinds share a group: each was capped on its own, so cap
		// the group too, and keep every batch (there are few).
		{
			kept, single := g.Items[:0], 0
			for _, it := range g.Items {
				if it.Count == 0 && it.Kind != eventExclusionExpired {
					if single >= perGroup {
						g.More++
						continue
					}
					single++
				}
				kept = append(kept, it)
			}
			g.Items = kept
		}
		if g.More < 0 {
			g.More = 0
		}
		out.Total += g.Count
		out.Groups = append(out.Groups, *g)
	}
	writeJSON(w, http.StatusOK, out)
}

// pageChanges serves the rest of one group (or one batch) the summary
// capped, newest first.
func (s *Server) pageChanges(w http.ResponseWriter, r *http.Request, f entity.EventSummaryFilter, group string, devices deviceIndex, red eventRedactor) {
	q := r.URL.Query()
	kinds := groupKinds(group)
	if kinds == nil {
		writeErr(w, http.StatusBadRequest, "unknown group")
		return
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "offset must be a whole number, 0 or more")
			return
		}
		offset = n
	}
	// upto is the cursor of the summary being continued. Paging stops at it,
	// so an event recorded since does not push an item already shown onto
	// the next page and show it twice (2.0 B2).
	var upto int64
	if v := q.Get("upto"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, http.StatusBadRequest, "upto takes the cursor a summary reported")
			return
		}
		upto = n
	}
	limit := atoiDefault(q.Get("limit"), 50)
	if limit <= 0 || limit > maxPerGroup {
		limit = maxPerGroup
	}
	f.Kinds = kinds
	f.UpToID = upto
	evs, err := s.store.PageEvents(r.Context(), f, q.Get("cause"), q.Get("batch"), offset, limit+1)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	more := len(evs) > limit
	if more {
		evs = evs[:limit]
	}
	items := make([]changeItem, 0, len(evs))
	for _, e := range evs {
		items = append(items, devices.item(red.event(eventFor(r, e))))
	}
	writeJSON(w, http.StatusOK, map[string]any{"group": group, "offset": offset, "upto": upto, "items": items, "more": more})
}

// expiredExclusions lists the exclusions whose expiry passed in [since,
// now], as items of the kept_out group. A viewer is not shown hidden ones,
// nor one whose target names a hidden device (hidden, from hiddenSubjects).
// One an operator ended early is left out: its stored exclusion_ended event,
// dated at the same instant, already says so.
func (s *Server) expiredExclusions(r *http.Request, hidden map[string]bool, since, now time.Time) ([]changeItem, error) {
	rows, err := s.store.ListExclusions(r.Context())
	if err != nil {
		return nil, err
	}
	ended, err := s.store.PageEvents(r.Context(), entity.EventSummaryFilter{Since: since, Kinds: []string{entity.EventExclusionEnded}}, "", "", 0, 500)
	if err != nil {
		return nil, err
	}
	endedAt := map[string]bool{}
	for _, ev := range ended {
		endedAt[ev.Target+"|"+ev.At.UTC().Format(time.RFC3339)] = true
	}
	viewer := !canSeeHidden(r)
	var out []changeItem
	for _, e := range rows {
		if e.ExpiresAt == nil || e.ExpiresAt.Before(since) || e.ExpiresAt.After(now) || (viewer && (e.Reach.Hidden() || hidden[e.Target])) {
			continue
		}
		if endedAt[e.Target+"|"+e.ExpiresAt.UTC().Format(time.RFC3339)] {
			continue
		}
		out = append(out, changeItem{Kind: eventExclusionExpired, At: *e.ExpiresAt, RecordedAt: *e.ExpiresAt,
			Target: e.Target, Old: string(e.Origin), New: string(e.Reach), Message: e.Reason})
		if len(out) == expiredExclusionCap {
			break
		}
	}
	return out, nil
}

// sqliteTime formats a recorded time the way the store groups batches by.
func sqliteTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z07:00") }

// deviceIndex finds the device an event is about, as the reader may see it
// now.
type deviceIndex struct {
	byID  map[string]*changeDevice
	byIP  map[string]*changeDevice
	byMAC map[string]*changeDevice
}

func newDeviceIndex(snap entity.Snapshot) deviceIndex {
	ix := deviceIndex{byID: map[string]*changeDevice{}, byIP: map[string]*changeDevice{}, byMAC: map[string]*changeDevice{}}
	for _, row := range buildHostRows(snap) {
		d := &changeDevice{StableID: row.StableID, Name: row.DisplayName, IP: row.PrimaryIP, DeviceClass: row.DeviceClass,
			Model: row.Model, Vendor: row.Vendor, Family: string(deviceclass.FamilyOf(row.DeviceClass)), Online: row.Online}
		ix.byID[row.StableID] = d
		for _, ip := range row.IPs {
			if _, taken := ix.byIP[ip]; !taken {
				ix.byIP[ip] = d
			}
		}
		for _, m := range row.MACs {
			ix.byMAC[strings.ToLower(m)] = d
		}
	}
	return ix
}

func (ix deviceIndex) item(e entity.Event) changeItem {
	it := changeItem{ID: e.ID, Kind: e.Kind, At: e.At, RecordedAt: e.RecordedAt, StableID: e.StableID,
		Old: e.Old, New: e.New, Target: e.Target, Message: e.Message, Cause: e.Cause}
	switch {
	case e.StableID != "":
		it.Device = ix.byID[e.StableID]
	case e.Target != "" && strings.HasPrefix(e.Kind, "exclusion_"):
		if d := ix.byIP[e.Target]; d != nil {
			it.Device = d
		} else {
			it.Device = ix.byMAC[strings.ToLower(e.Target)]
		}
	}
	return it
}

// handleChangesSeen records that the signed-in user looked at the changes
// view up to the cursor it was shown. Every role may mark its own; a caller
// with no account has nothing to mark.
func (s *Server) handleChangesSeen(w http.ResponseWriter, r *http.Request) {
	uid, ok, err := s.changesUser(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "not a user session")
		return
	}
	var req struct {
		Cursor *int64 `json:"cursor"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Cursor == nil || *req.Cursor < 0 {
		writeErr(w, http.StatusBadRequest, `send {"cursor": <the cursor the summary returned>}`)
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "bad JSON: unexpected data after the object")
		return
	}
	// A cursor beyond the newest event the reader may see would hide changes
	// not yet made, and the stored cursor, which the reply returns, would
	// say how many events there are about hidden devices.
	hidden, err := s.hiddenSubjects(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sum, err := s.store.SummarizeEvents(r.Context(), entity.EventSummaryFilter{AfterID: 1 << 62,
		ExcludeStableIDs: setKeys(hidden), HideHiddenExclusions: !canSeeHidden(r)})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cursor := min(*req.Cursor, sum.MaxID)
	now := time.Now().UTC()
	if err := s.store.SetChangesSeen(r.Context(), uid, cursor, now); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	id, at, _, err := s.store.ChangesSeen(r.Context(), uid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cursor": id, "last_looked": at.UTC()})
}
