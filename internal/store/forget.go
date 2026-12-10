package store

import (
	"context"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/netid"
	"github.com/breed007/Tessera/internal/observation"
)

// ForgetSubjectsFor returns every subject to delete when forgetting a host:
// its MACs, its addresses and its own identifier key (entity.SubjectsForHost),
// plus each device identifier last seen on one of its addresses (2.0 E4). A
// host re-keyed to a MAC keeps annotations made while it was keyed on an
// identifier under that identifier; without this they would come back when the
// device returned without its MAC.
//
// An identifier marked shared is left alone: it belongs to several devices,
// and its mark is what keeps it from linking them again. So is one last seen
// on another host's address.
func ForgetSubjectsFor(ctx context.Context, st ObservationLog, snap entity.Snapshot, hostID int64) ([]string, error) {
	subjects := snap.SubjectsForHost(hostID)
	mine := map[string]bool{}
	var addrs []string
	for _, a := range snap.Addresses {
		if a.HostID != nil && *a.HostID == hostID {
			mine[a.IP] = true
			addrs = append(addrs, a.IP)
		}
	}
	if len(addrs) == 0 {
		return subjects, nil
	}
	obs, err := st.ForSubjects(ctx, addrs)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, s := range subjects {
		have[s] = true
	}
	for _, o := range obs {
		if o.Attribute != observation.AttrDeviceID {
			continue
		}
		id, err := observation.NormalizeDeviceID(o.Value)
		if err != nil || have[id] {
			continue
		}
		have[id] = true
		ok, err := lastSeenOn(ctx, st, id, mine)
		if err != nil {
			return nil, err
		}
		if ok {
			subjects = append(subjects, id)
		}
	}
	return subjects, nil
}

// lastSeenOn reports whether id is unshared and its newest sighting is on one
// of the given addresses.
func lastSeenOn(ctx context.Context, st ObservationLog, id string, addrs map[string]bool) (bool, error) {
	own, err := st.ForSubjects(ctx, []string{id})
	if err != nil {
		return false, err
	}
	for _, o := range own {
		if o.Attribute == observation.AttrDeviceIDShared {
			return false, nil
		}
	}
	rows, _, err := st.QueryObservations(ctx, ObservationFilter{Attribute: string(observation.AttrDeviceID), Query: id, Limit: 1000})
	if err != nil {
		return false, err
	}
	for _, o := range rows { // newest first
		if v, err := observation.NormalizeDeviceID(o.Value); err != nil || v != id {
			continue
		}
		ip, _, err := netid.NormalizeIP(o.Subject)
		return err == nil && addrs[ip], nil
	}
	return false, nil
}
