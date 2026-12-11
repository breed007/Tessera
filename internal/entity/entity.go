// Package entity holds the reconciled "current best view" types (§3.2). These
// are fully rebuildable from the observation log by the reconciler — they are
// derived state, never a source of truth. Human (manual) annotations are the
// one exception: they are authoritative and survive reconciliation (§3.2).
package entity

import (
	"strings"
	"time"
)

// AddressState is the lifecycle of an IP binding (§3.2), aged by the reconciler
// (§3.3): active → stale → free as supporting observations age out; reserved is
// a human annotation.
type AddressState string

const (
	StateActive   AddressState = "active"
	StateStale    AddressState = "stale"
	StateFree     AddressState = "free"
	StateReserved AddressState = "reserved"
)

// Subnet is a slice of the address space (§3.2). Seeded by UniFi or inferred
// from traffic, or added manually.
type Subnet struct {
	ID        int64     `json:"id"`
	CIDR      string    `json:"cidr"`
	VLANID    *int      `json:"vlan_id,omitempty"`
	Name      string    `json:"name,omitempty"`
	Source    string    `json:"source"`
	Gateway   string    `json:"gateway,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Host is a physical/logical device (§3.2). StableID is the reconciler's
// identity key (e.g. "mac:aa:bb:.." or provisional "ip:10.0.0.5").
type Host struct {
	ID          int64  `json:"id"`
	StableID    string `json:"stable_id"`
	DisplayName string `json:"display_name,omitempty"`
	DeviceClass string `json:"device_class,omitempty"`
	OSGuess     string `json:"os_guess,omitempty"`
	OSVersion   string `json:"os_version,omitempty"` // bare release ("26.6", "13"); compose with OSGuess for display
	Model       string `json:"model,omitempty"`      // precise hardware model (mDNS self-report > UniFi)
	Firmware    string `json:"firmware,omitempty"`   // device firmware/version (UniFi gear via the controller)
	Confidence  int    `json:"confidence"`

	// How the classification was decided. DeviceClassBy and OSGuessBy name the
	// source that won the contest; the Rules lists are populated only when the
	// winner came from the inference layer, and name the rules that voted for it.
	//
	// This is what turns "my doorbell is misidentified" into "the
	// vendor:camera-maker rule fires before anything more specific can" — a bug
	// report versus a patch.
	DeviceClassBy    string   `json:"device_class_by,omitempty"`
	DeviceClassRules []string `json:"device_class_rules,omitempty"`
	OSGuessBy        string   `json:"os_guess_by,omitempty"`
	OSGuessRules     []string `json:"os_guess_rules,omitempty"`

	// DeviceIDs are the device identifiers (2.0 E4) that resolve to this
	// host now, sorted. A shared identifier resolves to no host and is never
	// listed. Merges stored against one of these still apply to the host
	// after it is re-keyed.
	DeviceIDs []string `json:"device_ids,omitempty"`

	IsExpected bool `json:"is_expected"`
	Ignored    bool `json:"ignored"` // an exclusion keeps this device out of alerts and review (no-alert or hidden)
	// SuspectedDecoy says the decoy heuristic has a suggestion, pending or
	// approved, on one of the host's addresses. Like Ignored it is set by
	// exclusion.Apply at read time, never stored.
	SuspectedDecoy bool      `json:"suspected_decoy,omitempty"`
	Tags           []string  `json:"tags,omitempty"` // operator tags (free-form, multiple)
	Icon           string    `json:"icon,omitempty"` // operator-chosen icon id; empty → auto (§M12)
	Notes          string    `json:"notes,omitempty"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`

	// Exclusion is the exclusion in effect for this host, if any. It is not
	// stored with the entity layer: it is attached when hosts are read, so a
	// new or deleted exclusion shows at once, without a reconcile.
	Exclusion *ExclusionMark `json:"exclusion,omitempty"`
	// Exclusions lists every exclusion in effect for this host, widest reach
	// first; Exclusion is its head.
	Exclusions []ExclusionMark `json:"exclusions,omitempty"`
}

// Interface is one MAC owned by a host (§3.2). A host can own several. Randomized
// (locally-administered) MACs are flagged so identity claims resting on them are
// down-weighted (§6).
type Interface struct {
	ID           int64  `json:"id"`
	HostID       int64  `json:"host_id"`
	MAC          string `json:"mac"`
	OUIVendor    string `json:"oui_vendor,omitempty"`
	IsRandomized bool   `json:"is_randomized"`
}

// Address is an IP and its current binding (§3.2).
type Address struct {
	ID        int64        `json:"id"`
	IP        string       `json:"ip"`
	IPVersion int          `json:"ip_version"`
	SubnetID  *int64       `json:"subnet_id,omitempty"`
	MAC       string       `json:"mac,omitempty"`
	HostID    *int64       `json:"host_id,omitempty"`
	State     AddressState `json:"state"`
	DHCP      string       `json:"dhcp,omitempty"` // "reserved" (static mapping) | "dynamic", from the DHCP server
	FirstSeen time.Time    `json:"first_seen"`
	LastSeen  time.Time    `json:"last_seen"`
	// Foreign lists when another device held the address (2.0 B2): facts
	// recorded against it then are that device's, not its holder's now.
	// Not served: when a hidden device held an address is about that device.
	Foreign []Span `json:"-"`
}

// Span is a time range, From inclusive and To exclusive. A zero From is
// open toward the past.
type Span struct {
	From, To time.Time
}

// InSpans reports whether t falls in any of spans.
func InSpans(spans []Span, t time.Time) bool {
	for _, s := range spans {
		if !t.Before(s.From) && t.Before(s.To) {
			return true
		}
	}
	return false
}

// Service is an observed listening service on a host/address (§3.2).
type Service struct {
	ID        int64     `json:"id"`
	HostID    *int64    `json:"host_id,omitempty"`
	AddressID *int64    `json:"address_id,omitempty"`
	Proto     string    `json:"proto"`
	Port      int       `json:"port"`
	Banner    string    `json:"banner,omitempty"`
	Source    string    `json:"source"`
	LastSeen  time.Time `json:"last_seen"`
}

// Topology is a host's physical placement from UniFi port↔MAC (§3.2).
type Topology struct {
	ID         int64  `json:"id"`
	HostID     int64  `json:"host_id"`
	Switch     string `json:"switch"`
	SwitchPort string `json:"switch_port"`
	Speed      string `json:"speed,omitempty"` // negotiated link speed in Mbps (uplinks)
	VLAN       *int   `json:"vlan,omitempty"`
	Source     string `json:"source"`
}

// Conflict records a disagreement between two sources on a high-value attribute
// (§3.3). Conflicts are surfaced, not silently resolved; the higher-confidence
// value stays current.
type Conflict struct {
	ID        int64     `json:"id"`
	Subject   string    `json:"subject"`
	Attribute string    `json:"attribute"`
	ValueA    string    `json:"value_a"`
	SourceA   string    `json:"source_a"`
	CountA    int       `json:"count_a"`     // supporting observations for value A
	LastSeenA time.Time `json:"last_seen_a"` // most recent observation of value A
	ValueB    string    `json:"value_b"`
	SourceB   string    `json:"source_b"`
	CountB    int       `json:"count_b"`
	LastSeenB time.Time `json:"last_seen_b"`
	// ConfA and ConfB are the confidence of the observation behind each
	// side, as reported (not decayed).
	ConfA    int       `json:"conf_a"`
	ConfB    int       `json:"conf_b"`
	OpenedAt time.Time `json:"opened_at"`
	Resolved bool      `json:"resolved"`
}

// ConflictResolution is an operator's decision on a conflict: which value is the
// source of truth for a (subject, attribute), plus an optional note. It is
// workflow state (not a network observation) and persists independently of the
// derived conflict list — the chosen value is ALSO written as a manual
// annotation so it actually wins reconciliation.
type ConflictResolution struct {
	Subject      string    `json:"subject"`
	Attribute    string    `json:"attribute"`
	ChosenValue  string    `json:"chosen_value"`
	ChosenSource string    `json:"chosen_source"`
	Note         string    `json:"note,omitempty"`
	ResolvedAt   time.Time `json:"resolved_at"`
	ResolvedBy   string    `json:"resolved_by,omitempty"`
}

// SecuritySuppression is an operator's decision to acknowledge/accept a security
// finding so it stops counting as active (and stops firing alerts), with an
// optional note explaining why. Keyed by host + service; a zero port (proto "")
// suppresses a host-level finding such as "large attack surface". Workflow state,
// independent of the derived findings list.
type SecuritySuppression struct {
	StableID     string     `json:"stable_id"`
	Proto        string     `json:"proto,omitempty"`
	Port         int        `json:"port,omitempty"`
	Note         string     `json:"note,omitempty"`
	SuppressedAt time.Time  `json:"suppressed_at"`
	SuppressedBy string     `json:"suppressed_by,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"` // nil = indefinite
}

// Active reports whether the suppression is still in effect at the given time
// (indefinite suppressions are always active).
func (s SecuritySuppression) Active(now time.Time) bool {
	return s.ExpiresAt == nil || now.Before(*s.ExpiresAt)
}

// SourcePrecedence is an operator policy: for the named attribute, always prefer
// this source's value (the reconciler picks it in the fold; manual still wins).
// Resolves a whole class of conflicts at once.
type SourcePrecedence struct {
	Attribute string    `json:"attribute"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// HostMerge is an operator decision that two host identities are the same device:
// the Secondary stable_id folds into the Primary during reconciliation (the
// reconciler canonicalizes host keys through these links — append-safe, no log
// rewrite). Split = delete the link.
type HostMerge struct {
	Secondary string    `json:"secondary"`
	Primary   string    `json:"primary"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// AvailabilityEvent records an online/offline transition for a host (online =
// has at least one active address). Appended only when the state flips, so the
// table is bounded by transitions, not time.
type AvailabilityEvent struct {
	StableID string    `json:"stable_id,omitempty"`
	Online   bool      `json:"online"`
	At       time.Time `json:"at"`
}

// Event is one persisted change in the network — the append-only "what changed"
// history that powers the Activity feed and lets API consumers sync
// incrementally by cursor. Written by the reconcile-delta detector (transition-
// based, so it doesn't flap), independent of whether webhook alerting is on.
type Event struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`      // new_device|device_offline|device_online|ip_changed|conflict|risky_service
	StableID string    `json:"stable_id"` // the host (or conflict subject) the change is about
	Message  string    `json:"message"`   // human-readable summary
	Old      string    `json:"old,omitempty"`
	New      string    `json:"new,omitempty"`
	// RecordedAt is when the event was written; At is when the change
	// happened. They differ for a departure reported late (2.0 U4).
	RecordedAt time.Time `json:"recorded_at"`
	// Cause, when set, names why this event was reported together with
	// others (EventCause*). Target names what the event is about when it is
	// not a device: an exclusion's target or a collector's name.
	Cause  string `json:"cause,omitempty"`
	Target string `json:"target,omitempty"`
}

// EventFilter selects events for ListEvents. SinceID returns only events with a
// higher id (the incremental-sync cursor); Kinds, when non-empty, restricts to
// those kinds; Limit caps the result (newest first when SinceID is zero).
type EventFilter struct {
	SinceID int64
	Kinds   []string
	Limit   int
	// ExcludeStableIDs leaves out events about these subjects before the
	// limit applies, so a page (and the cursor taken from it) holds only
	// events the reader may see.
	ExcludeStableIDs []string
	// HideHiddenExclusions leaves out events about exclusions whose reach is
	// hidden: they name the device they hide, so a viewer never sees them.
	HideHiddenExclusions bool
}

// Snapshot is the full reconciled entity layer at a point in time. The
// reconciler rebuilds it from the log and the store persists it atomically
// (Reset + insert), which is exactly the §3.3 "reconstructable by replaying the
// observation log from empty" acceptance test.
type Snapshot struct {
	Subnets    []Subnet    `json:"subnets"`
	Hosts      []Host      `json:"hosts"`
	Interfaces []Interface `json:"interfaces"`
	Addresses  []Address   `json:"addresses"`
	Services   []Service   `json:"services"`
	Topology   []Topology  `json:"topology"`
	Conflicts  []Conflict  `json:"conflicts"`

	// Displaced lists the inference results operators have overridden
	// (2.0 E7), ordered by host id then attribute.
	Displaced []Displaced `json:"displaced,omitempty"`

	// SharedDeviceIDs lists the device identifiers the reconciler found on two
	// devices and so keyed nothing on (2.0 E4). It belongs to a replay and is
	// not stored with the entity layer; `tessera diff` reports it.
	SharedDeviceIDs []string `json:"-"`
}

// SubjectsForHost returns the observation-log subjects that make up a host — its
// interface MAC(s) and bound IP(s). These are the keys to delete when forgetting
// a device (so it can be rediscovered fresh).
func (s Snapshot) SubjectsForHost(hostID int64) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, i := range s.Interfaces {
		if i.HostID == hostID {
			add(i.MAC)
		}
	}
	for _, a := range s.Addresses {
		if a.HostID != nil && *a.HostID == hostID {
			add(a.IP)
		}
	}
	// A host keyed on its own identifier (2.0 E4) carries its annotations
	// under that key.
	for _, h := range s.Hosts {
		if h.ID == hostID && !strings.HasPrefix(h.StableID, "mac:") && !strings.HasPrefix(h.StableID, "ip:") {
			add(h.StableID)
		}
	}
	return out
}
