package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/collector/active"
	"github.com/breed007/Tessera/internal/entity"
)

// handleVersion reports the marketing version + build stamp for the UI footer.
// Public (shown on the login screen too).
func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": s.version, "build": s.build})
}

// handleStatus reports collector connection health (UniFi, Fingerbank). Read-only,
// so any authenticated user may see it.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	var out []collector.Status
	if s.statuses != nil {
		out = s.statuses()
	}
	if out == nil {
		out = []collector.Status{}
	}
	writeJSON(w, http.StatusOK, viewerStatuses(r, out))
}

// On-demand rescan: actively probe a single host's addresses or a whole subnet
// right now, then reconcile. A host has few addresses and probes in seconds, so
// it runs synchronously; a subnet can be hundreds of targets, so it runs in the
// background and the UI refreshes on its own. Both are admin-only (they put
// traffic on the network) and gentle (the prober's rate limiter + bounded
// concurrency + SPAN-safe egress apply).

type rescanHostRequest struct {
	StableID string `json:"stable_id"`
}

type rescanSubnetRequest struct {
	SubnetID int64 `json:"subnet_id"`
}

func (s *Server) handleRescanHost(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	if s.rescan == nil {
		writeErr(w, http.StatusServiceUnavailable, "rescan unavailable")
		return
	}
	var req rescanHostRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	ctx := r.Context()
	snap, err := s.entitiesAll(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	host, ok := findHost(snap, req.StableID)
	if !ok {
		writeErr(w, http.StatusNotFound, "host not found")
		return
	}
	// A device excluded from probing is refused as a whole, whatever its
	// current address bindings say: a MAC exclusion follows the device, and
	// the device's addresses here may be newer than the registry's view.
	for _, m := range host.Exclusions {
		if m.Reach.NoProbe() {
			writeExcluded(w, "this device is excluded from probing", m.ID, m.Target, m.Reason)
			return
		}
	}
	var targets []netip.Addr
	for _, a := range snap.Addresses {
		if a.HostID != nil && *a.HostID == host.ID {
			if ip, err := netip.ParseAddr(a.IP); err == nil {
				targets = append(targets, ip)
			}
		}
	}
	if len(targets) == 0 {
		writeErr(w, http.StatusBadRequest, "host has no probeable addresses")
		return
	}
	// The prober refuses excluded addresses at the point of send regardless;
	// filtering here lets the answer say so instead of reporting a probe.
	targets, excluded, first := s.withoutExcluded(targets)
	if len(targets) == 0 {
		writeExcluded(w, "this device is excluded from probing", first.ID, first.Target, first.Reason)
		return
	}
	// Synchronous: a host is a handful of addresses, done in seconds.
	if err := s.rescan(ctx, targets); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditf(ctx, who, "host.rescan", "%s (%d addresses)", req.StableID, len(targets))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "probed": len(targets), "excluded": excluded})
}

func (s *Server) handleRescanSubnet(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireOperator(w, r)
	if !ok {
		return
	}
	if s.rescan == nil {
		writeErr(w, http.StatusServiceUnavailable, "rescan unavailable")
		return
	}
	var req rescanSubnetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON")
		return
	}
	snap, err := s.store.LoadEntities(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cidr := ""
	for _, sn := range snap.Subnets {
		if sn.ID == req.SubnetID {
			cidr = sn.CIDR
			break
		}
	}
	if cidr == "" {
		writeErr(w, http.StatusNotFound, "subnet not found")
		return
	}
	targets, skipped, err := active.EnumerateTargets([]string{cidr})
	if err != nil || len(targets) == 0 {
		writeErr(w, http.StatusBadRequest, "subnet not probeable: "+cidr)
		return
	}
	targets, excluded, first := s.withoutExcluded(targets)
	if len(targets) == 0 {
		writeExcluded(w, "every address in "+cidr+" is excluded from probing", first.ID, first.Target, first.Reason)
		return
	}
	// Asynchronous: a subnet can be hundreds of targets and take minutes. Detach
	// from the request context so it isn't canceled when we return 202; the UI
	// refreshes once the background reconcile lands.
	bg := context.WithoutCancel(r.Context())
	go func() {
		if err := s.rescan(bg, targets); err != nil {
			s.log.Warn("subnet rescan failed", "cidr", cidr, "err", err)
		}
	}()
	s.auditf(r.Context(), who, "subnet.rescan", "%s (%d targets)", cidr, len(targets))
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "started": true, "cidr": cidr, "targets": len(targets), "excluded": excluded, "skipped": skipped,
	})
}

// withoutExcluded drops the addresses a no-probe exclusion covers. first is
// the exclusion that blocked the first dropped address (zero if none).
func (s *Server) withoutExcluded(targets []netip.Addr) (kept []netip.Addr, excluded int, first entity.Exclusion) {
	for _, t := range targets {
		if e, ok := s.exclusions.ProbeExclusion(t); ok {
			if excluded == 0 {
				first = e
			}
			excluded++
			continue
		}
		kept = append(kept, t)
	}
	return kept, excluded, first
}

// writeExcluded answers a rescan an exclusion refused with 409, naming the
// exclusion in the message and as fields, so the operator can find the rule
// that blocked it (2.0 B1).
func writeExcluded(w http.ResponseWriter, msg string, id int64, target, reason string) {
	msg = fmt.Sprintf("%s (exclusion %d on %s", msg, id, target)
	if reason != "" {
		msg += ": " + reason
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": msg + ")", "exclusion_id": id, "exclusion_target": target,
	})
}
