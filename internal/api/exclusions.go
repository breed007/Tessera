package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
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
	// Covers lists the devices the exclusion applies to now, or for a
	// pending suggestion would apply to once approved (2.0 U5), up to
	// maxCovers of them; CoversCount counts them all. An expired
	// exclusion covers nothing.
	Covers      []coveredHost `json:"covers,omitempty"`
	CoversCount int           `json:"covers_count"`
}

// coveredHost is one device an exclusion applies to.
type coveredHost struct {
	StableID string `json:"stable_id"`
	Name     string `json:"name,omitempty"`
	IP       string `json:"ip,omitempty"`
	// Via is set when the exclusion reaches the device without naming it
	// (entity.ViaLastKnownAddress).
	Via string `json:"via,omitempty"`
}

// maxCovers bounds the devices listed per exclusion; a wide range can cover
// hundreds, and the count says how many.
const maxCovers = 20

type exclusionRequest struct {
	Target        string `json:"target"`
	Reach         string `json:"reach"`
	Reason        string `json:"reason"`
	Origin        string `json:"origin,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`      // RFC3339
	ExpiresInDays int    `json:"expires_in_days,omitempty"` // alternative to expires_at
	ConfirmBroad  bool   `json:"confirm_broad,omitempty"`   // required for ranges wider than a /16 (IPv4) or /48 (IPv6)
}

// exclusionScope is what a caller may learn while reading exclusions: the
// snapshot of devices it is shown, and for a viewer the subjects of hidden
// devices, which no exclusion it is shown may name (2.0 B1, U5).
type exclusionScope struct {
	snap   entity.Snapshot
	hidden map[string]bool // nil for an operator or admin
	ipOf   map[int64]string
}

func (s *Server) exclusionScope(r *http.Request) (exclusionScope, error) {
	all, err := s.entitiesAll(r.Context())
	if err != nil {
		return exclusionScope{}, err
	}
	sc := exclusionScope{snap: all}
	if !canSeeHidden(r) {
		if sc.hidden, err = s.viewerHidden(r.Context(), all); err != nil {
			return exclusionScope{}, err
		}
		sc.snap = s.forViewer(r, s.exclusions.Hide(all))
	}
	// One address per device, an active one when it has one.
	sc.ipOf = map[int64]string{}
	active := map[int64]bool{}
	for _, a := range sc.snap.Addresses {
		if a.HostID == nil || a.State == entity.StateFree {
			continue
		}
		id := *a.HostID
		if sc.ipOf[id] == "" || (a.State == entity.StateActive && !active[id]) {
			sc.ipOf[id] = a.IP
			active[id] = a.State == entity.StateActive
		}
	}
	return sc, nil
}

// visible reports whether the caller may see e, and returns the addresses of
// a MAC or FQDN target it may see. A hidden exclusion names the device it
// hides and why, so a viewer is not shown it (2.0 B1); nor one whose target
// is a hidden device, nor a hidden device's address among those a MAC or
// name target excludes.
func (sc exclusionScope) visible(e entity.Exclusion, addrs []string) ([]string, bool) {
	if sc.hidden == nil {
		return addrs, true
	}
	// viewerHidden already counts a host name that stands for a hidden
	// device as one of its subjects.
	if e.Reach.Hidden() || sc.hidden[e.Target] {
		return nil, false
	}
	return slices.DeleteFunc(slices.Clone(addrs), func(a string) bool { return sc.hidden[a] }), true
}

// viewerHidden is everything that names a hidden device to a viewer: the
// hidden devices' own subjects (exclusion.HiddenSubjects), plus each host
// name exclusion target that stands for one. A name stands for a hidden
// device when it resolves, or last resolved, to one of its addresses, or
// when it is the device's name, so a name whose lookup fails is caught too.
// Exclusion lists and change history filter on it alike (2.0 U5).
func (s *Server) viewerHidden(ctx context.Context, all entity.Snapshot) (map[string]bool, error) {
	hidden, _, err := s.viewerHiddenNames(ctx, all)
	return hidden, err
}

// viewerHiddenNames is viewerHidden, and the host names the hidden devices
// go by (normalized, whole names only), for taking them out of event text.
func (s *Server) viewerHiddenNames(ctx context.Context, all entity.Snapshot) (map[string]bool, map[string]bool, error) {
	hidden, err := s.hiddenOf(ctx, all)
	if err != nil {
		return nil, nil, err
	}
	if len(hidden) == 0 {
		return hidden, nil, nil
	}
	names, whole := map[string]bool{}, map[string]bool{}
	addName := func(v string, own bool) {
		if n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), ".")); n != "" && !strings.ContainsAny(n, " \t") {
			names[n] = true
			names[firstLabel(n)] = true
			if own {
				whole[n] = true
			}
		}
	}
	for _, h := range all.Hosts {
		if h.Exclusion != nil && h.Exclusion.Reach.Hidden() {
			addName(h.DisplayName, true)
		}
	}
	// The hostnames the hidden devices were seen with too, not only the
	// name shown: an operator's label ("Bench unit") replaces the hostname
	// as the display name, and an FQDN target that names the hostname must
	// still stay out of a viewer's list (2.0 B2). Only the names recorded
	// against a device's own keys (MAC, stable id) are taken out of event
	// text: a name recorded against a hidden address may be the visible
	// device that holds it now.
	var own, addrs []string
	for k := range hidden {
		if _, err := netip.ParseAddr(strings.TrimPrefix(k, "ip:")); err == nil {
			addrs = append(addrs, k)
		} else {
			own = append(own, k)
		}
	}
	for _, set := range []struct {
		subjects []string
		own      bool
	}{{own, true}, {addrs, false}} {
		seenNames, err := s.store.HostnamesFor(ctx, set.subjects)
		if err != nil {
			return nil, nil, err
		}
		for _, n := range seenNames {
			addName(n, set.own)
		}
	}
	rows, err := s.store.ListExclusions(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range rows {
		if e.Kind != entity.TargetFQDN {
			continue
		}
		if names[e.Target] || names[firstLabel(e.Target)] {
			hidden[e.Target] = true
			continue
		}
		for _, a := range append(s.exclusions.Addresses(e.ID), e.Resolved...) {
			if hidden[a] {
				hidden[e.Target] = true
				break
			}
		}
	}
	return hidden, whole, nil
}

func firstLabel(name string) string {
	first, _, _ := strings.Cut(name, ".")
	return first
}

// coverage maps each exclusion id to the devices it covers in the scope's
// snapshot: for one in effect, from the marks Apply left on each host; for a
// pending suggestion, the devices now at its address.
func (sc exclusionScope) coverage(rows []entity.Exclusion, now time.Time) map[int64][]coveredHost {
	out := map[int64][]coveredHost{}
	byID := map[int64]entity.Host{}
	for _, h := range sc.snap.Hosts {
		byID[h.ID] = h
		for _, m := range h.Exclusions {
			out[m.ID] = append(out[m.ID], coveredHost{StableID: h.StableID, Name: h.DisplayName, IP: sc.ipOf[h.ID], Via: m.Via})
		}
	}
	for _, e := range rows {
		if !e.Pending() || e.Expired(now) || e.Kind != entity.TargetIP {
			continue
		}
		for _, a := range sc.snap.Addresses {
			if a.IP != e.Target || a.HostID == nil || a.State == entity.StateFree {
				continue
			}
			if h, ok := byID[*a.HostID]; ok {
				out[e.ID] = append(out[e.ID], coveredHost{StableID: h.StableID, Name: h.DisplayName, IP: a.IP})
			}
		}
	}
	return out
}

// exclusionView builds the API form of e for the scope; ok is false when the
// caller may not see it.
func (s *Server) exclusionView(sc exclusionScope, cov map[int64][]coveredHost, e entity.Exclusion, now time.Time) (exclusionView, bool) {
	var addrs []string
	if e.Kind == entity.TargetMAC || e.Kind == entity.TargetFQDN {
		addrs = s.exclusions.Addresses(e.ID)
	}
	addrs, ok := sc.visible(e, addrs)
	if !ok {
		return exclusionView{}, false
	}
	v := exclusionView{Exclusion: e, State: e.State(now), Addresses: addrs}
	if v.State != "expired" {
		c := cov[e.ID]
		v.CoversCount = len(c)
		if len(c) > maxCovers {
			c = c[:maxCovers]
		}
		v.Covers = c
	}
	return v, true
}

func (s *Server) handleListExclusions(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.ListExclusions(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sc, err := s.exclusionScope(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now()
	cov := sc.coverage(rows, now)
	out := make([]exclusionView, 0, len(rows))
	for _, e := range rows {
		if v, ok := s.exclusionView(sc, cov, e, now); ok {
			out = append(out, v)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// oneExclusionView is the API form of e alone, for a write's reply.
func (s *Server) oneExclusionView(r *http.Request, e entity.Exclusion) exclusionView {
	now := time.Now()
	sc, err := s.exclusionScope(r)
	if err != nil {
		return exclusionView{Exclusion: e, State: e.State(now)}
	}
	v, _ := s.exclusionView(sc, sc.coverage([]entity.Exclusion{e}, now), e, now)
	return v
}

// exclusionUpdate changes an exclusion's reason or expiry (2.0 U5). Each part
// is optional; at most one of the expiry fields may be set, and with none the
// expiry is left as it is.
type exclusionUpdate struct {
	Reason        *string `json:"reason,omitempty"`
	ExpiresAt     string  `json:"expires_at,omitempty"`      // RFC3339
	ExpiresInDays int     `json:"expires_in_days,omitempty"` // alternative to expires_at
	NeverExpires  bool    `json:"never_expires,omitempty"`   // remove the expiry
	ExpireNow     bool    `json:"expire_now,omitempty"`      // end it now; it stays listed as expired
	ConfirmBroad  bool    `json:"confirm_broad,omitempty"`   // renewing a range wider than a /16 (IPv4) or /48 (IPv6)
}

func (s *Server) handleUpdateExclusion(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad exclusion id")
		return
	}
	var req exclusionUpdate
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	setters := 0
	for _, set := range []bool{strings.TrimSpace(req.ExpiresAt) != "", req.ExpiresInDays != 0, req.NeverExpires, req.ExpireNow} {
		if set {
			setters++
		}
	}
	if setters > 1 {
		writeErr(w, http.StatusBadRequest, "set at most one of expires_at, expires_in_days, never_expires and expire_now")
		return
	}
	if setters == 0 && req.Reason == nil {
		writeErr(w, http.StatusBadRequest, "nothing to change: send a reason or an expiry")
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
		writeErr(w, http.StatusConflict, "this exclusion comes from the controller; change it there")
		return
	}
	if e.Origin == entity.OriginSuggested && setters > 0 {
		// The heuristic rewrites an automatic exclusion's expiry away, and a
		// pending one has no effect to end. Removing it is the way out, and
		// Tessera then does not suggest that address again.
		writeErr(w, http.StatusConflict, "an exclusion Tessera suggested has no expiry to set; remove it instead, and Tessera will not suggest that address again")
		return
	}
	now := time.Now().UTC()
	reason := e.Reason
	if req.Reason != nil {
		if reason, err = exclusion.CleanReason(*req.Reason); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	expires := e.ExpiresAt
	switch {
	case req.ExpireNow:
		if e.Expired(now) {
			writeErr(w, http.StatusConflict, "this exclusion has already expired")
			return
		}
		expires = &now
	case req.NeverExpires:
		expires = nil
	case req.ExpiresInDays != 0:
		if req.ExpiresInDays < 0 || req.ExpiresInDays > exclusion.MaxExpiryDays {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("expires_in_days must be between 1 and %d; use never_expires for an exclusion that never expires", exclusion.MaxExpiryDays))
			return
		}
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
	if setters > 0 && !req.ExpireNow {
		if expires, err = exclusion.CheckExpiry(expires, now); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// Renewing an expired exclusion brings it back into effect; refuse
		// when another one already does the same job, as creating would.
		if e.Expired(now) {
			// Renewing a wide range takes the same second yes as creating one.
			if exclusion.IsBroad(e.Kind, e.Target) && !req.ConfirmBroad {
				writeErr(w, http.StatusBadRequest, "target is a very wide range; resend with confirm_broad set to renew it")
				return
			}
			rows, err := s.store.ListExclusions(ctx)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			for _, x := range rows {
				if x.ID != e.ID && x.Target == e.Target && x.Reach == e.Reach && x.InEffect(now) {
					writeErr(w, http.StatusConflict, fmt.Sprintf("exclusion %d already covers %s with reach %s", x.ID, x.Target, x.Reach))
					return
				}
			}
		}
	}
	// Ending early and renewing are recorded, so a window in which probing
	// resumed shows in the change history.
	event := ""
	switch {
	case req.ExpireNow:
		event = entity.EventExclusionEnded
	case setters > 0 && e.Expired(now):
		event = entity.EventExclusionRenewed
	}
	if err := s.store.UpdateExclusion(ctx, id, reason, expires, event); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "exclusion not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	what := "never expires"
	switch {
	case req.ExpireNow:
		what = "expired now"
	case expires != nil:
		what = "expires " + expires.Format(time.RFC3339)
	}
	if req.Reason != nil {
		what += ", reason changed"
	}
	s.auditf(ctx, who, "exclusion.update", "#%d %s %s %s (%s)", id, e.Reach, e.Kind, e.Target, what)
	s.loadExclusions(ctx)
	e.Reason, e.ExpiresAt = reason, expires
	writeJSON(w, http.StatusOK, s.oneExclusionView(r, e))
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
	writeJSON(w, http.StatusCreated, s.oneExclusionView(r, e))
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
	// Detached, as in refreshExclusions: a client that hangs up mid-change
	// must not leave the prober on the old set.
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := s.exclusions.Load(lctx); err != nil {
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
