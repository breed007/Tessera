package api

import (
	"net/http"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/coverage"
	"github.com/breed007/Tessera/internal/entity"
)

// A collector's raw error names its configuration: a lease file's path, a
// controller's or hypervisor's address, a DNS server's URL. Credentials are
// removed from it before it is stored (internal/redact), and operators and
// admins see the rest. A viewer is given only the plain sentences: the
// state, the reason and what the change history says, never the raw text
// (2.0 U6).

// viewerCoverage removes the raw errors from a coverage report.
func viewerCoverage(r *http.Request, rep coverage.Report) coverage.Report {
	if canSeeHidden(r) {
		return rep
	}
	for i := range rep.Collectors {
		rep.Collectors[i].Error = ""
	}
	for i := range rep.CannotSee {
		rep.CannotSee[i].Detail = ""
	}
	return rep
}

// viewerStatuses removes the raw errors from the collectors' statuses.
func viewerStatuses(r *http.Request, sts []collector.Status) []collector.Status {
	if canSeeHidden(r) {
		return sts
	}
	out := make([]collector.Status, len(sts))
	for i, st := range sts {
		st.Err = ""
		if st.Warning != nil {
			w := *st.Warning
			w.Detail = ""
			st.Warning = &w
		}
		out[i] = st
	}
	return out
}

// eventFor is e as the caller may see it: a collector's unreachable event
// carries the raw error in New, which a viewer is not shown.
func eventFor(r *http.Request, e entity.Event) entity.Event {
	if !canSeeHidden(r) && e.Kind == entity.EventCollectorUnreachable {
		e.New = ""
	}
	return e
}
