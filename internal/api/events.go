package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// handleEvents serves the change history (the Activity feed + consumer sync).
//
//	GET /api/events?since=<id>&kind=<k1,k2>&limit=<n>
//
// With since>0 it returns events newer than that id in ascending order (an
// incremental-sync cursor); otherwise the newest first. The response carries a
// `cursor` = the highest id returned, to pass as the next `since`.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	var kinds []string
	if k := strings.TrimSpace(q.Get("kind")); k != "" {
		for _, part := range strings.Split(k, ",") {
			if p := strings.TrimSpace(part); p != "" {
				kinds = append(kinds, p)
			}
		}
	}
	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()
	// Events about hidden devices are left out like the devices are, and a
	// viewer never sees them (2.0 B1). The store leaves them out before the
	// limit, so the cursor is the last event the reader was shown and says
	// nothing about any it was not.
	hidden, red, err := s.hiddenForEvents(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	evs, err := s.store.ListEvents(ctx, entity.EventFilter{SinceID: since, Kinds: kinds, Limit: limit, ExcludeStableIDs: setKeys(hidden),
		HideHiddenExclusions: !canSeeHidden(r)})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// cursor = highest id in the page (0 when empty), for the next ?since=.
	var cursor int64
	for _, e := range evs {
		if e.ID > cursor {
			cursor = e.ID
		}
	}
	if evs == nil {
		evs = []entity.Event{}
	}
	for i := range evs {
		evs[i] = red.event(eventFor(r, evs[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": evs, "cursor": cursor})
}
