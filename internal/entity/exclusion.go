package entity

import "time"

// Reach is how far an exclusion goes. no-probe and no-alert are independent;
// hidden implies both (an operator who hides a device does not want it probed
// or alerted on either).
type Reach string

const (
	ReachNoProbe Reach = "no-probe" // the active prober never sends it a packet
	ReachNoAlert Reach = "no-alert" // discovered and shown, never alerts or enters review
	ReachHidden  Reach = "hidden"   // kept in the log, absent from lists and exports unless asked for
)

// Reaches lists the valid reach values, mildest first.
var Reaches = []Reach{ReachNoProbe, ReachNoAlert, ReachHidden}

// Valid reports whether r is a known reach.
func (r Reach) Valid() bool {
	return r == ReachNoProbe || r == ReachNoAlert || r == ReachHidden
}

// NoProbe reports whether this reach stops the prober.
func (r Reach) NoProbe() bool { return r == ReachNoProbe || r == ReachHidden }

// NoAlert reports whether this reach keeps a device out of alerts and review.
func (r Reach) NoAlert() bool { return r == ReachNoAlert || r == ReachHidden }

// Hidden reports whether this reach removes a device from lists and exports.
func (r Reach) Hidden() bool { return r == ReachHidden }

// Origin is who created an exclusion.
type Origin string

const (
	OriginOperator   Origin = "operator"   // created by a person, in effect at once
	OriginController Origin = "controller" // read from a controller (a declared honeypot), in effect at once
	OriginSuggested  Origin = "suggested"  // proposed by a heuristic; no effect until approved
)

// Valid reports whether o is a known origin.
func (o Origin) Valid() bool {
	return o == OriginOperator || o == OriginController || o == OriginSuggested
}

// TargetKind is the form of an exclusion's target.
type TargetKind string

const (
	TargetIP   TargetKind = "ip"
	TargetCIDR TargetKind = "cidr"
	TargetMAC  TargetKind = "mac"
	TargetFQDN TargetKind = "fqdn"
)

// Exclusion tells Tessera to leave an address, range, interface or name alone,
// to a chosen reach. It is operator workflow state, kept outside the
// observation log; it changes what Tessera does and shows, never what it has
// recorded.
type Exclusion struct {
	ID         int64      `json:"id"`
	Target     string     `json:"target"` // normalized: canonical IP, masked CIDR, lower-case colon MAC, lower-case FQDN
	Kind       TargetKind `json:"kind"`
	Reach      Reach      `json:"reach"`
	Reason     string     `json:"reason,omitempty"`
	Origin     Origin     `json:"origin"`
	CreatedAt  time.Time  `json:"created_at"`
	CreatedBy  string     `json:"created_by,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"` // nil = indefinite
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	ApprovedBy string     `json:"approved_by,omitempty"`

	// Resolved holds the addresses an FQDN target resolved to the last time
	// resolution succeeded. It is persisted so a restart with DNS down still
	// excludes them.
	Resolved   []string   `json:"resolved,omitempty"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
}

// Pending reports whether the exclusion is a suggestion still waiting for an
// operator's approval.
func (e Exclusion) Pending() bool { return e.Origin == OriginSuggested && e.ApprovedAt == nil }

// Expired reports whether the exclusion's expiry has passed at now.
func (e Exclusion) Expired(now time.Time) bool {
	return e.ExpiresAt != nil && !now.Before(*e.ExpiresAt)
}

// InEffect reports whether the exclusion applies at now: not expired, and not
// a suggestion waiting for approval.
func (e Exclusion) InEffect(now time.Time) bool { return !e.Pending() && !e.Expired(now) }

// State names the exclusion's status for display: active, expired or pending.
func (e Exclusion) State(now time.Time) string {
	switch {
	case e.Pending():
		return "pending"
	case e.Expired(now):
		return "expired"
	}
	return "active"
}

// ExclusionMark is the exclusion that applies to a host, attached when the
// host is read so every view can say why a device is treated differently.
// When several apply, the one with the widest reach is shown.
type ExclusionMark struct {
	ID     int64  `json:"id"`
	Target string `json:"target"`
	Reach  Reach  `json:"reach"`
	Reason string `json:"reason,omitempty"`
	Origin Origin `json:"origin"`
	// Via says how the exclusion reaches a host it does not name. The only
	// value is ViaLastKnownAddress: a MAC exclusion keeps probes off the
	// addresses its device last held, and this host is on one of them. Such
	// a mark is no-probe only, whatever the exclusion's own reach, because
	// the host may be another device.
	Via string `json:"via,omitempty"`
	// FromHidden says the mark comes from a hidden exclusion, which a viewer
	// must not learn of (2.0 B1). It is never serialized.
	FromHidden bool `json:"-"`
}

// DecoyActor is who the decoy heuristic creates its suggestions as. A host on
// an address with such a row, pending or approved, is a suspected decoy.
const DecoyActor = "decoy-heuristic"

// ViaLastKnownAddress marks a host excluded only because its address is in a
// MAC exclusion's last-known address set.
const ViaLastKnownAddress = "last-known-address"
