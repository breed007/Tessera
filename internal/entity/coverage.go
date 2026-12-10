package entity

import "time"

// Firing is one inference rule's or identity probe's coverage on this
// network (2.0 E6): what it matches now and when it last fired. Hosts and Decided describe the latest rebuild; LastFired
// is kept across rebuilds and never moves backward, so a rule that fired on a
// device since forgotten still shows when it last fired.
type Firing struct {
	Kind string `json:"kind"` // "rule" or "identity"
	ID   string `json:"id"`   // rule id ("banner:openwrt") or identifier kind ("sshfp")
	// Hosts is, for a rule, the hosts whose evidence it matches now; for an
	// identity probe, the distinct identifiers of its kind in the log.
	Hosts int `json:"hosts"`
	// Decided is, for a rule, the hosts whose inferred class or OS it is one
	// of the deciding rules for; for an identity probe, the hosts keyed on an
	// identifier of its kind.
	Decided   int        `json:"decided"`
	LastFired *time.Time `json:"last_fired,omitempty"`
}

// CollectorSample is one completed collection cycle and how many devices it
// reported: the history the collapse warning compares against (2.0 E6).
type CollectorSample struct {
	Collector string    `json:"collector"`
	At        time.Time `json:"at"`
	Count     int       `json:"count"`
}
