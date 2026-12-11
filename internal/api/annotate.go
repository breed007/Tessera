package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/netid"
	"github.com/breed007/Tessera/internal/observation"
)

// manualConfidence: human annotations are authoritative (§3.2); they enter the
// log at full confidence and the reconciler's manual-wins rule keeps them
// current regardless of any discovered value.
const manualConfidence = 100

// annotateRequest is the body of POST /api/host/annotate. Only the provided
// fields are written; omitted fields are left untouched.
type annotateRequest struct {
	StableID    string    `json:"stable_id"`
	DisplayName *string   `json:"display_name,omitempty"`
	DeviceClass *string   `json:"device_class,omitempty"`
	Model       *string   `json:"model,omitempty"`
	IsExpected  *bool     `json:"is_expected,omitempty"`
	Ignored     *bool     `json:"ignored,omitempty"`
	Tags        *[]string `json:"tags,omitempty"`
	Notes       *string   `json:"notes,omitempty"`
	Icon        *string   `json:"icon,omitempty"` // icon id; "" reverts to auto (§M12)
	// Clear hands claims back to the sources (2.0 U3): every value an
	// operator set for them on this device is retracted, including a
	// conflict resolution, so the reconciler's own winner shows again.
	// Recording an empty value does not do that: an empty kind is dropped
	// and the older correction stays, and an empty model wins as "unknown".
	Clear []string `json:"clear,omitempty"` // display_name | device_class | model | os_guess
}

// clearable maps each claim an operator can hand back to the attributes their
// own answers for it are recorded under. A name can also have been settled as
// a hostname conflict.
var clearable = map[string][]observation.Attribute{
	"display_name": {observation.AttrDisplayName, observation.AttrHostname},
	"device_class": {observation.AttrDeviceClass},
	"model":        {observation.AttrModel},
	"os_guess":     {observation.AttrOSGuess},
}

// clearManual retracts the operator's own observations of attrs among the
// rows the reconciler folds into the device (hostObservations: its key, its
// hardware addresses, its addresses, a former identifier and the hosts merged
// into it, and an identifier it shares with other devices) and any
// resolution recorded under one of its keys. It returns how many log rows
// were removed and whether any was on a shared identifier, which clears the
// value for every device that carries it.
func (s *Server) clearManual(ctx context.Context, stableID string, attrs []observation.Attribute) (removed int64, onShared bool, err error) {
	keys := []string{stableID}
	var obs []observation.Observation
	var shared map[string]bool
	snap, err := s.entitiesAll(ctx)
	if err != nil {
		return 0, false, err
	}
	if h, ok := findHost(snap, stableID); ok {
		var merged []string
		if obs, merged, shared, err = s.hostObservations(ctx, snap, h); err != nil {
			return 0, false, err
		}
		keys = append(keys, merged...)
		for _, i := range snap.Interfaces {
			if i.HostID == h.ID {
				keys = append(keys, "mac:"+i.MAC)
			}
		}
		for _, a := range snap.Addresses {
			if a.HostID != nil && *a.HostID == h.ID {
				keys = append(keys, "ip:"+a.IP)
			}
		}
	} else if obs, err = s.store.ForSubjects(ctx, []string{stableID, stableIDValue(stableID)}); err != nil {
		return 0, false, err
	}
	want := map[observation.Attribute]bool{}
	for _, a := range attrs {
		want[a] = true
		for _, k := range dedupe(keys) {
			if err := s.store.DeleteResolution(ctx, k, string(a)); err != nil {
				return 0, false, err
			}
		}
	}
	for _, o := range obs {
		if o.Source != observation.SourceManual || !want[o.Attribute] {
			continue
		}
		n, err := s.store.DeleteObservation(ctx, o.ID)
		if err != nil {
			return removed, onShared, err
		}
		removed += n
		if n > 0 && o.SubjectType == observation.SubjectHost && shared[o.Subject] {
			onShared = true
		}
	}
	return removed, onShared, nil
}

func (s *Server) handleAnnotate(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	var req annotateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	subjectType, subject, err := subjectFromStableID(req.StableID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	rec := func(attr observation.Attribute, value string) bool {
		if _, err := s.sink.Record(ctx, observation.SourceManual, subjectType, subject, attr, value, manualConfidence); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return false
		}
		return true
	}

	// Clear is checked before anything is written: an unknown name, or a
	// claim both cleared and set, changes nothing.
	set := map[string]bool{"display_name": req.DisplayName != nil, "device_class": req.DeviceClass != nil, "model": req.Model != nil}
	for _, c := range req.Clear {
		if _, ok := clearable[c]; !ok {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("clear: %q is not one of display_name, device_class, model, os_guess", c))
			return
		}
		if set[c] {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("clear: %s is also being set; do one or the other", c))
			return
		}
	}

	wrote := false
	// The 1.x ignored flag is an exclusion now. It goes first, so a request
	// that cannot be honored changes nothing.
	if req.Ignored != nil {
		host := entity.Host{StableID: req.StableID}
		if snap, err := s.entitiesAll(ctx); err == nil {
			if h, ok := findHost(snap, req.StableID); ok {
				host = h
			}
		}
		still, err := s.setIgnored(ctx, who, host, *req.Ignored, false)
		if errors.Is(err, errBadStableID) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !*req.Ignored && still != nil {
			writeErr(w, http.StatusConflict, fmt.Sprintf("exclusion %d (%s, %s) also keeps this device out of review, so nothing was changed; an admin can remove it in Settings, or through DELETE /api/v1/exclusions/%d", still.ID, still.Target, still.Reach, still.ID))
			return
		}
		wrote = true
	}
	// cleared is how many of the operator's rows a clear removed. Zero means
	// there was nothing of theirs to hand back, and the caller should say so.
	var cleared int64
	clearedShared := false
	clearedNames := dedupe(append([]string(nil), req.Clear...))
	// handedBack names the cleared fields that held a value of the
	// operator's, so the reply can say per field what went back to the
	// sources and what was theirs all along (2.0 B2).
	handedBack := []string{}
	for _, c := range clearedNames {
		n, onShared, err := s.clearManual(ctx, req.StableID, clearable[c])
		cleared += n
		if n > 0 {
			handedBack = append(handedBack, c)
		}
		clearedShared = clearedShared || onShared
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		wrote = true
	}
	if req.DisplayName != nil {
		if !rec(observation.AttrDisplayName, *req.DisplayName) {
			return
		}
		wrote = true
	}
	if req.DeviceClass != nil {
		if !rec(observation.AttrDeviceClass, *req.DeviceClass) {
			return
		}
		wrote = true
	}
	if req.Model != nil {
		if !rec(observation.AttrModel, *req.Model) {
			return
		}
		wrote = true
	}
	if req.IsExpected != nil {
		if !rec(observation.AttrIsExpected, boolString(*req.IsExpected)) {
			return
		}
		wrote = true
	}
	if req.Tags != nil {
		// Normalize: trim, drop empties and commas (the storage delimiter).
		clean := make([]string, 0, len(*req.Tags))
		for _, t := range *req.Tags {
			t = strings.ReplaceAll(strings.TrimSpace(t), ",", " ")
			if t != "" {
				clean = append(clean, t)
			}
		}
		if !rec(observation.AttrTags, strings.Join(clean, ",")) {
			return
		}
		wrote = true
	}
	if req.Notes != nil {
		if !rec(observation.AttrNotes, *req.Notes) {
			return
		}
		wrote = true
	}
	if req.Icon != nil {
		if !rec(observation.AttrIcon, *req.Icon) {
			return
		}
		wrote = true
	}
	if !wrote {
		writeErr(w, http.StatusBadRequest, "no annotation fields provided")
		return
	}

	if len(clearedNames) > 0 {
		// Clearing deletes log rows (ARCHITECTURE.md §3.1), so the audit names
		// what was handed back and how many rows went, without the values.
		s.auditf(ctx, who, "host.annotate", "%s cleared %s (%d rows deleted)", req.StableID, strings.Join(clearedNames, ","), cleared)
	} else {
		s.auditf(ctx, who, "host.annotate", "%s", req.StableID)
	}
	s.reconcileNow(ctx)
	resp := map[string]any{"status": "ok", "stable_id": req.StableID}
	if len(clearedNames) > 0 {
		resp["cleared"] = cleared
		resp["handed_back"] = handedBack
		// A value set on an identifier other devices also present is
		// cleared for all of them, and the caller should say so.
		if clearedShared {
			resp["cleared_shared"] = true
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// reserveRequest is the body of POST /api/address/reserve.
type reserveRequest struct {
	IP       string `json:"ip"`
	Reserved bool   `json:"reserved"`
}

func (s *Server) handleReserve(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	var req reserveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	ip, version, err := netid.NormalizeIP(req.IP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad ip")
		return
	}
	subjectType := observation.SubjectIPv4
	if version == 6 {
		subjectType = observation.SubjectIPv6
	}
	value := "released"
	if req.Reserved {
		value = "reserved"
	}
	if _, err := s.sink.Record(r.Context(), observation.SourceManual, subjectType, ip,
		observation.AttrReservation, value, manualConfidence); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditf(r.Context(), who, "address.reserve", "%s reserved=%v", ip, req.Reserved)
	s.reconcileNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "ip": ip, "reserved": req.Reserved})
}

// reconcileNow refreshes the entity layer so the annotation is reflected at once.
func (s *Server) reconcileNow(ctx context.Context) {
	if s.reconcile == nil {
		return
	}
	if err := s.reconcile(ctx); err != nil {
		s.log.Warn("post-annotation reconcile failed", "err", err)
	}
}

// subjectFromStableID maps a host stable_id ("mac:..", "ip:.." or a device
// identifier such as "udn:..") to the subject
// type and normalized identifier a manual observation should carry, so it routes
// back to that host in reconciliation.
func subjectFromStableID(stableID string) (observation.SubjectType, string, error) {
	v := stableIDValue(stableID)
	if v == "" {
		return "", "", errBadStableID
	}
	switch {
	case strings.HasPrefix(stableID, "mac:"):
		mac, err := netid.NormalizeMAC(v)
		if err != nil || mac != v {
			return "", "", errBadStableID
		}
		return observation.SubjectMAC, v, nil
	case strings.HasPrefix(stableID, "ip:"):
		_, version, err := netid.NormalizeIP(v)
		if err != nil {
			return "", "", errBadStableID
		}
		if version == 6 {
			return observation.SubjectIPv6, v, nil
		}
		return observation.SubjectIPv4, v, nil
	case observation.IsDeviceIDKey(stableID):
		// A host keyed on its own identifier (2.0 E4) has no MAC, and its
		// address can change, so the annotation is recorded against the key
		// itself. The reconciler resolves the key when it folds, so the
		// annotation follows the host if it later gains a MAC.
		id, _ := observation.NormalizeDeviceID(stableID)
		return observation.SubjectHost, id, nil
	default:
		return "", "", errBadStableID
	}
}

func stableIDValue(stableID string) string {
	if i := strings.IndexByte(stableID, ':'); i >= 0 {
		return stableID[i+1:]
	}
	return ""
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

var errBadStableID = &apiError{"unrecognized host id"}

type apiError struct{ msg string }

func (e *apiError) Error() string { return e.msg }
