package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// Exclusions (2.0 E2): GET is for any signed-in user; writes need the operator
// role and are audited. Only operator exclusions are created here: controller
// exclusions come from the controller poller, suggestions from the decoy
// heuristic (both E3), and a suggestion takes effect only once approved.

// exclusionView is one exclusion as the API returns it.
type exclusionView struct {
	entity.Exclusion
	State string `json:"state"` // active | expired | pending
	// Addresses is what a MAC or FQDN target excludes right now.
	Addresses []string `json:"addresses,omitempty"`
}

type exclusionRequest struct {
	Target        string `json:"target"`
	Reach         string `json:"reach"`
	Reason        string `json:"reason"`
	Origin        string `json:"origin,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`      // RFC3339
	ExpiresInDays int    `json:"expires_in_days,omitempty"` // alternative to expires_at
	ConfirmBroad  bool   `json:"confirm_broad,omitempty"`   // required for ranges wider than a /16 (IPv4) or /48 (IPv6)
}

func (s *Server) handleListExclusions(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListExclusions(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now()
	// A hidden exclusion names the device it hides and why, so a viewer
	// does not see it (2.0 B1).
	viewer := !canSeeHidden(r)
	out := make([]exclusionView, 0, len(rows))
	for _, e := range rows {
		if viewer && e.Reach.Hidden() {
			continue
		}
		v := exclusionView{Exclusion: e, State: e.State(now)}
		if e.Kind == entity.TargetMAC || e.Kind == entity.TargetFQDN {
			v.Addresses = s.exclusions.Addresses(e.ID)
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateExclusion(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	var req exclusionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	if req.Origin != "" && req.Origin != string(entity.OriginOperator) {
		writeErr(w, http.StatusBadRequest, "only operator exclusions can be created through the API")
		return
	}
	now := time.Now().UTC()
	var expires *time.Time
	switch {
	case req.ExpiresInDays < 0 || req.ExpiresInDays > exclusion.MaxExpiryDays:
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("expires_in_days must be between 1 and %d; omit it for an exclusion that never expires", exclusion.MaxExpiryDays))
		return
	case req.ExpiresInDays > 0:
		t := now.AddDate(0, 0, req.ExpiresInDays)
		expires = &t
	case strings.TrimSpace(req.ExpiresAt) != "":
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "expires_at must be RFC3339")
			return
		}
		expires = &t
	}
	e, err := exclusion.NewOperator(req.Target, entity.Reach(req.Reach), req.Reason, expires, req.ConfirmBroad, who.username, now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	existing, err := s.store.ListExclusions(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, x := range existing {
		if x.Target == e.Target && x.Reach == e.Reach && x.InEffect(now) {
			writeErr(w, http.StatusConflict, fmt.Sprintf("exclusion %d already covers %s with reach %s", x.ID, x.Target, x.Reach))
			return
		}
	}
	id, err := s.store.AddExclusion(ctx, e)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	e.ID = id
	s.auditf(ctx, who, "exclusion.add", "#%d %s %s %s", id, e.Reach, e.Kind, e.Target)
	// Refresh, not Load: a new FQDN is resolved now, so it applies before the
	// next sweep starts. The registry swaps its view atomically, so a sweep
	// already running sees the exclusion from its next send on.
	s.refreshExclusions(ctx)
	v := exclusionView{Exclusion: e, State: e.State(time.Now())}
	if e.Kind == entity.TargetMAC || e.Kind == entity.TargetFQDN {
		v.Addresses = s.exclusions.Addresses(id)
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleDeleteExclusion(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad exclusion id")
		return
	}
	ctx := r.Context()
	e, err := s.store.GetExclusion(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "exclusion not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if e.Origin == entity.OriginController {
		// The controller re-declares it on its next poll; deleting it here
		// would only open a window in which the decoy gets probed.
		writeErr(w, http.StatusConflict, "this exclusion comes from the controller; remove it there")
		return
	}
	if err := s.store.DeleteExclusion(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditf(ctx, who, "exclusion.delete", "#%d %s %s %s", id, e.Reach, e.Kind, e.Target)
	s.loadExclusions(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleApproveExclusion(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad exclusion id")
		return
	}
	ctx := r.Context()
	if err := s.store.ApproveExclusion(ctx, id, who.username, time.Now().UTC()); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "no pending suggestion with that id")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditf(ctx, who, "exclusion.approve", "#%d", id)
	s.refreshExclusions(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// loadExclusions rebuilds the shared registry after a change, without DNS.
func (s *Server) loadExclusions(ctx context.Context) {
	if err := s.exclusions.Load(ctx); err != nil {
		s.log.Warn("exclusions: reload after change failed", "err", err)
	}
}

// refreshExclusions rebuilds the registry and resolves FQDN targets. Detached
// from the request's cancellation so a client that hangs up cannot leave the
// registry without the change it just made.
func (s *Server) refreshExclusions(ctx context.Context) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := s.exclusions.Refresh(rctx, nil); err != nil {
		s.log.Warn("exclusions: refresh after change failed", "err", err)
	}
}

// ── the 1.x ignored flag, kept working on top of exclusions ──────────────────

// ignoredReason is the reason recorded when the 1.x Ignore action creates an
// exclusion, so the device list says where it came from.
const ignoredReason = "Ignored from the device list"

// hostTarget is the exclusion target that names a host: its MAC when it is
// keyed by one, otherwise its address.
// The value must parse as that kind of target, so a malformed id cannot turn
// into a host-name exclusion that matches nothing.
func hostTarget(stableID string) (string, error) {
	want := entity.TargetMAC
	v, ok := strings.CutPrefix(stableID, "mac:")
	if !ok {
		want = entity.TargetIP
		v, ok = strings.CutPrefix(stableID, "ip:")
	}
	if !ok {
		return "", errBadStableID
	}
	kind, norm, err := exclusion.ParseTarget(v)
	if err != nil || kind != want {
		return "", errBadStableID
	}
	return norm, nil
}

// hostTargets lists the exclusion targets that name a host, the one an ignore
// should create first. A host keyed on its own identifier (2.0 E4) has no
// target of that kind, so it is named by its addresses, newest first: the same
// target its provisional ip: key gave it before 2.0. Un-ignoring removes the
// host's own ignore rows on any of them, so a device that moved can still be
// un-ignored.
func (s *Server) hostTargets(ctx context.Context, host entity.Host) ([]string, error) {
	if !observation.IsDeviceIDKey(host.StableID) {
		t, err := hostTarget(host.StableID)
		if err != nil {
			return nil, err
		}
		return []string{t}, nil
	}
	snap, err := s.store.LoadEntities(ctx)
	if err != nil {
		return nil, err
	}
	var addrs []entity.Address
	for _, a := range snap.Addresses {
		if a.HostID != nil && host.ID != 0 && *a.HostID == host.ID {
			addrs = append(addrs, a)
		}
	}
	sort.SliceStable(addrs, func(i, j int) bool {
		if !addrs[i].LastSeen.Equal(addrs[j].LastSeen) {
			return addrs[i].LastSeen.After(addrs[j].LastSeen)
		}
		return addrs[i].IP < addrs[j].IP
	})
	var out []string
	for _, a := range addrs {
		if kind, norm, err := exclusion.ParseTarget(a.IP); err == nil && kind == entity.TargetIP {
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return nil, errBadStableID
	}
	return out, nil
}

// setIgnored maps the 1.x "ignored" flag (annotate and bulk actions) onto
// exclusions, so /api/v1 clients keep working. Ignoring creates an operator
// no-alert exclusion on the host's own target; un-ignoring deletes the operator
// no-alert exclusions on exactly that target. A host that a wider exclusion
// still covers stays ignored, and the returned mark says which one.
//
// A batch passes batch=true: the registry is then reloaded once by the caller
// rather than per host, and no mark is returned.
func (s *Server) setIgnored(ctx context.Context, who principal, host entity.Host, ignored, batch bool) (*entity.ExclusionMark, error) {
	targets, err := s.hostTargets(ctx, host)
	if err != nil {
		return nil, err
	}
	target := targets[0]
	rows, err := s.store.ListExclusions(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if ignored {
		if host.Exclusion != nil && host.Exclusion.Reach.NoAlert() {
			return host.Exclusion, nil // already out of review
		}
		e, err := exclusion.NewOperator(target, entity.ReachNoAlert, ignoredReason, nil, false, who.username, now)
		if err != nil {
			return nil, err
		}
		id, err := s.store.AddExclusion(ctx, e)
		if err != nil {
			return nil, err
		}
		s.auditf(ctx, who, "exclusion.add", "#%d %s %s %s (ignore)", id, e.Reach, e.Kind, e.Target)
		if !batch {
			s.loadExclusions(ctx)
		}
		return nil, nil
	}
	// Un-ignore. Decide before changing anything: if an exclusion other than
	// the host's own ignore rows keeps it out of review, refuse and leave
	// those rows in place, so a refused request has no side effects.
	own := map[int64]bool{}
	for _, x := range rows {
		if slices.Contains(targets, x.Target) && x.Reach == entity.ReachNoAlert && x.Origin == entity.OriginOperator {
			own[x.ID] = true
		}
	}
	for i, m := range host.Exclusions {
		if m.Reach.NoAlert() && !own[m.ID] {
			return &host.Exclusions[i], nil
		}
	}
	changed := false
	for _, x := range rows {
		if own[x.ID] {
			if err := s.store.DeleteExclusion(ctx, x.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			s.auditf(ctx, who, "exclusion.delete", "#%d %s %s %s (un-ignore)", x.ID, x.Reach, x.Kind, x.Target)
			changed = true
		}
	}
	if batch {
		return nil, nil
	}
	if changed {
		s.loadExclusions(ctx)
	}
	return nil, nil
}
