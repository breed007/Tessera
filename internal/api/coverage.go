package api

import (
	"net/http"
	"time"

	"github.com/breed007/Tessera/internal/collector/passive"
	"github.com/breed007/Tessera/internal/coverage"
)

// handleCoverage serves GET /api/v1/coverage (2.0 E6): every inference rule
// and identity probe with what it matches here and when it last fired, each collector's
// health, and what this install cannot see. Read-only, so any authenticated
// user may see it.
func (s *Server) handleCoverage(w http.ResponseWriter, r *http.Request) {
	if s.coverage != nil {
		rep, err := s.coverage(r.Context())
		if err != nil {
			s.log.Error("coverage failed", "err", err)
			writeErr(w, http.StatusInternalServerError, "coverage unavailable")
			return
		}
		writeJSON(w, http.StatusOK, rep)
		return
	}
	firings, err := s.store.ListCoverage(r.Context())
	if err != nil {
		s.log.Error("coverage failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "coverage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, coverage.Build(time.Now(), firings, nil, coverage.Visibility{CaptureBuilt: passive.CaptureBuilt}))
}
