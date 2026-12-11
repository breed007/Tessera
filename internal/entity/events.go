package entity

import "time"

// Event kinds in the change history. The first six date from 1.x and are
// also what the webhook sends; the rest are history only (2.0 U4).
const (
	EventNewDevice    = "new_device"
	EventOffline      = "device_offline"
	EventOnline       = "device_online"
	EventIPChanged    = "ip_changed"
	EventConflict     = "conflict"
	EventRiskyService = "risky_service"

	// A device's kind, model, operating system or name changed. Old and New
	// hold the values.
	EventKindChanged  = "kind_changed"
	EventModelChanged = "model_changed"
	EventOSChanged    = "os_changed"
	EventNameChanged  = "name_changed"

	// An exclusion was added, removed or approved. Target is the exclusion's
	// target, Old its origin and New its reach.
	EventExclusionAdded    = "exclusion_added"
	EventExclusionRemoved  = "exclusion_removed"
	EventExclusionApproved = "exclusion_approved"
	// An operator ended an exclusion early, or renewed one that had ended
	// (2.0 U5), so a window in which probing resumed stays on record.
	EventExclusionEnded   = "exclusion_ended"
	EventExclusionRenewed = "exclusion_renewed"

	// A collector's health changed (2.0 E6). Target is the collector. For a
	// collapse, Old is the baseline and New the count it reported.
	EventCollectorCollapsed   = "collector_collapsed"
	EventCollectorUnreachable = "collector_unreachable"
	EventCollectorPartial     = "collector_partial"
	EventCollectorRecovered   = "collector_recovered"
	EventCollectorAccepted    = "collector_accepted"
	// A collector that keeps changing state is recorded once as flapping and
	// once more when it is steady again (2.0 B2). New is the state it
	// settled in: "ok", "unreachable" or "collapsed".
	EventCollectorFlapping = "collector_flapping"
	EventCollectorSteady   = "collector_steady"
)

// Causes for events reported together.
const (
	// EventCauseHeld: a collector hold ended (its smaller count was accepted
	// or the hold reached its bound) and these devices were still gone.
	EventCauseHeld = "held"
	// EventCauseCatchUp: the first run after a long gap found these devices
	// gone.
	EventCauseCatchUp = "catch_up"
	// EventCauseReturned: devices back after a held or catch-up report.
	EventCauseReturned = "returned"
)

// EventSummaryFilter selects the events a change summary covers: those with
// an id above AfterID, or, when AfterID is zero, those recorded at or after
// Since. The exclusion fields work as in EventFilter.
type EventSummaryFilter struct {
	AfterID int64
	Since   time.Time
	// UpToID, when positive, leaves out events newer than it: the cursor
	// of the summary a page continues, so events recorded since do not
	// shift the pages (2.0 B2).
	UpToID               int64
	Kinds                []string // when non-empty, only these kinds
	ExcludeStableIDs     []string
	HideHiddenExclusions bool
	// PerGroup caps the events returned for each (kind, cause, batch);
	// zero returns counts only.
	PerGroup int
}

// EventCount is how many events of one kind, cause and batch a summary
// window holds. Batch is the recorded time shared by events reported
// together (empty when Cause is empty).
type EventCount struct {
	Kind  string
	Cause string
	Batch string
	Count int
}

// EventSummary is the store's answer to a change summary: every count, the
// newest events of each (kind, cause, batch) up to the cap, newest first,
// and the highest event id in the table.
type EventSummary struct {
	Counts []EventCount
	Events []Event
	MaxID  int64
	// Subjects lists each distinct (kind, subject) among the single events
	// (no cause), so a reader can count devices rather than events: one
	// device whose kind changed four times is one device changed (2.0 B2).
	// The subject is the stable id, or the target when there is none.
	Subjects []EventSubject
}

// EventSubject is one kind of event about one subject in a summary window.
type EventSubject struct {
	Kind    string
	Subject string
}
