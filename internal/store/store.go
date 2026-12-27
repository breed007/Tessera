// Package store is the storage seam. Everything above it is driver-agnostic;
// the SQLite implementation lives in store/sqlite and Postgres can slot in later
// behind the same interfaces. The seam deliberately splits the append-only log
// from the entity layer so the §2 "one rule" is enforced by which interface a
// component is handed.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// ObservationLog is the append-only log (§3.1). Collectors (via observation.Sink)
// only ever get the Append capability; the reconciler additionally reads it back.
type ObservationLog interface {
	// Append writes one immutable observation and returns its assigned id.
	Append(ctx context.Context, obs observation.Observation) (id int64, err error)
	// AppendBatch writes many observations in one transaction (the buffered,
	// high-throughput write path under a busy SPAN — §M8).
	AppendBatch(ctx context.Context, obs []observation.Observation) error
	// Each streams observations in (observed_at, id) order — the canonical
	// replay order — invoking fn for each. afterID > 0 resumes after a cursor.
	Each(ctx context.Context, afterID int64, fn func(observation.Observation) error) error
	// CountObservations returns the number of rows in the log.
	CountObservations(ctx context.Context) (int64, error)
	// RecentObservations returns the newest observations (for the UI's
	// observation drill-down), most recent first.
	RecentObservations(ctx context.Context, limit int) ([]observation.Observation, error)
	// QueryObservations returns a filtered, paginated page of observations
	// (newest first) plus the total matching the filter — for the searchable
	// observations page.
	QueryObservations(ctx context.Context, f ObservationFilter) (rows []observation.Observation, total int, err error)
	// ObservationFacets returns the distinct sources and attributes present, for
	// populating the observation filter dropdowns, leaving out rows about the
	// exclude subjects as ObservationFilter.ExcludeSubjects does.
	ObservationFacets(ctx context.Context, exclude []string) (sources, attributes []string, err error)
	// ForSubjects returns observations whose subject is in subjects, newest
	// first — the provenance trail behind an entity (§1 honest confidence).
	ForSubjects(ctx context.Context, subjects []string) ([]observation.Observation, error)
	// HostnamesFor returns the distinct hostname values observed for
	// subjects. It reads only the hostname rows, by the subject index.
	HostnamesFor(ctx context.Context, subjects []string) ([]string, error)
	// RecentAddresses returns the addresses observed since since: each
	// address subject (MAC empty), and each address an ip_binding row bound
	// a MAC to (with that MAC and the row's source).
	RecentAddresses(ctx context.Context, since time.Time) ([]AddressSighting, error)
	// RecentMACHostnames returns the distinct (MAC, host name) pairs that
	// hostname rows about a MAC recorded since since.
	RecentMACHostnames(ctx context.Context, since time.Time) ([]NameSighting, error)
	// LastObservationID returns the id of the newest row in the log, 0 when
	// it is empty. Writes are serialized, so every row with an id up to it
	// has been committed: a read can be held to what an earlier read saw.
	LastObservationID(ctx context.Context) (int64, error)
	// CompactLog collapses repeated identical observations (same source, subject,
	// attribute, and value) down to just their first and latest occurrence —
	// bounding the append-only log's growth while preserving first_seen/last_seen
	// and the reconciled result. Returns the number of rows removed (§M9).
	CompactLog(ctx context.Context) (removed int64, err error)
}

// AddressSighting is one address seen in the log lately, with the MAC an
// ip_binding row bound to it and that row's source, or no MAC when the
// address was the subject.
type AddressSighting struct {
	MAC    string
	Addr   string
	Source observation.Source
}

// NameSighting is a host name recorded lately for a MAC.
type NameSighting struct {
	MAC  string
	Name string
}

// ObservationFilter narrows and pages the observation query. Empty fields are
// ignored; Query substring-matches subject or value.
type ObservationFilter struct {
	Source    string
	Attribute string
	Query     string
	Limit     int
	Offset    int
	// ExcludeSubjects leaves out rows about these subjects, and rows whose
	// value names one (an address bound to a MAC); the total counts what is
	// left. The read API passes hidden devices' subjects (2.0 B1).
	ExcludeSubjects []string
	// ExcludeSpans leaves out rows about an address recorded inside one of
	// its spans: the times another device than its holder now held it
	// (entity.Address.Foreign). A viewer's raw log leaves these out as the
	// device ledger does, so a hidden device's name recorded against an
	// address it has left is not shown (2.0 B2 follow-up).
	ExcludeSpans map[string][]entity.Span
	// UpToID, when above zero, leaves out rows with a higher id: rows
	// written after the caller worked out what to exclude, which that
	// decision has not seen yet.
	UpToID int64
}

// EntityStore persists the reconciled entity layer (§3.2). Only the reconciler
// writes it. ReplaceEntities is atomic (truncate + insert in one transaction),
// which is how a full replay-from-empty rebuild lands without exposing a torn
// state to readers.
type EntityStore interface {
	ReplaceEntities(ctx context.Context, snap entity.Snapshot) error
	LoadEntities(ctx context.Context) (entity.Snapshot, error)
}

// ConflictStore persists operator decisions on conflicts (which value is the
// source of truth). It is workflow state, kept separately from the derived
// conflict list and merged in at read time, keyed by (subject, attribute).
type ConflictStore interface {
	ListResolutions(ctx context.Context) ([]entity.ConflictResolution, error)
	SetResolution(ctx context.Context, r entity.ConflictResolution) error
	DeleteResolution(ctx context.Context, subject, attribute string) error
}

// SecuritySuppressionStore persists operator acknowledgements of security
// findings (accept-risk), with a note. Workflow state, kept separately from the
// derived findings list and merged in at read time, keyed by (stable_id, proto,
// port); a zero port suppresses a host-level finding.
type SecuritySuppressionStore interface {
	ListSecuritySuppressions(ctx context.Context) ([]entity.SecuritySuppression, error)
	SetSecuritySuppression(ctx context.Context, s entity.SecuritySuppression) error
	DeleteSecuritySuppression(ctx context.Context, stableID, proto string, port int) error
}

// ForgetStore deletes all trace of a device so it can be rediscovered fresh, and
// supports age-based pruning of dormant devices. Forgetting removes the device's
// log observations (by subject) plus its workflow state (resolutions,
// suppressions) — a deliberate, admin-only departure from the append-only log,
// for cleaning up decommissioned hardware / deleted VMs.
type ForgetStore interface {
	// ForgetSubjects deletes log observations for the given subjects and the
	// host's workflow state; returns the number of observations removed.
	ForgetSubjects(ctx context.Context, stableID string, subjects []string) (removed int64, err error)
	// LastSeenBySubject returns the newest non-manual observation time per
	// subject — the "last seen on the network" signal used by auto-prune.
	LastSeenBySubject(ctx context.Context) (map[string]time.Time, error)
	// DeleteObservation removes one log row by id (surgical artifact removal).
	DeleteObservation(ctx context.Context, id int64) (removed int64, err error)
	// DeleteObservations removes log rows matching a filter (e.g. all bindings of
	// one IP, or a single host's open-port). At least one filter field must be set.
	DeleteObservations(ctx context.Context, f ObsDeleteFilter) (removed int64, err error)
}

// ObsDeleteFilter selects observations to delete; set fields are AND-combined,
// and at least one must be non-empty (deleting the whole log is refused).
type ObsDeleteFilter struct {
	Subject     string // exact subject
	Attribute   string // exact attribute
	Value       string // exact value
	ValuePrefix string // value LIKE prefix% (e.g. "tcp/443|" for a port's banners)
}

func (f ObsDeleteFilter) Empty() bool {
	return f.Subject == "" && f.Attribute == "" && f.Value == "" && f.ValuePrefix == ""
}

// AvailabilityStore persists device online/offline history (one row per
// transition) for uptime reporting.
type AvailabilityStore interface {
	// LatestAvailability returns the most recent online state per stable_id.
	LatestAvailability(ctx context.Context) (map[string]bool, error)
	// AppendAvailability records new transition events.
	AppendAvailability(ctx context.Context, events []entity.AvailabilityEvent) error
	// AvailabilityForHost returns a host's transition events, oldest first.
	AvailabilityForHost(ctx context.Context, stableID string) ([]entity.AvailabilityEvent, error)
	// AllAvailability returns every host's transition events, oldest first — used
	// to reconstruct the network-wide online-count timeline.
	AllAvailability(ctx context.Context) ([]entity.AvailabilityEvent, error)
}

// MergeStore persists operator "these hosts are the same device" links, folded
// into reconciliation by canonicalizing host keys.
type MergeStore interface {
	ListMerges(ctx context.Context) ([]entity.HostMerge, error)
	SetMerge(ctx context.Context, m entity.HostMerge) error
	DeleteMerge(ctx context.Context, secondary string) error
}

// PrecedenceStore persists the source-precedence policy (attribute → preferred
// source), folded into reconciliation.
type PrecedenceStore interface {
	ListPrecedence(ctx context.Context) ([]entity.SourcePrecedence, error)
	SetPrecedence(ctx context.Context, p entity.SourcePrecedence) error
	DeletePrecedence(ctx context.Context, attribute string) error
}

// EventStore persists the append-only change history (the Activity feed + the
// incremental-sync cursor for API consumers).
type EventStore interface {
	AppendEvents(ctx context.Context, events []entity.Event) error
	ListEvents(ctx context.Context, f entity.EventFilter) ([]entity.Event, error)
	// CountEvents returns the number of rows currently in the change history.
	CountEvents(ctx context.Context) (int64, error)
	// PruneEvents keeps the most recent `keep` events and deletes older rows,
	// bounding the table on a long-running instance. keep<=0 is a no-op.
	PruneEvents(ctx context.Context, keep int) (removed int64, err error)

	// SummarizeEvents counts a window's events by kind, cause and batch and
	// returns the newest of each (2.0 U4); PageEvents returns the rest of one.
	SummarizeEvents(ctx context.Context, f entity.EventSummaryFilter) (entity.EventSummary, error)
	PageEvents(ctx context.Context, f entity.EventSummaryFilter, cause, batch string, offset, limit int) ([]entity.Event, error)
	// ChangesSeen and SetChangesSeen keep where each user last looked at the
	// changes view.
	ChangesSeen(ctx context.Context, userID int64) (eventID int64, at time.Time, found bool, err error)
	SetChangesSeen(ctx context.Context, userID, eventID int64, at time.Time) error
}

// ErrNotFound is returned when a keyed row does not exist.
var ErrNotFound = errors.New("store: not found")

// ExclusionStore persists exclusions (2.0 E2): what the prober must not touch,
// what must not alert, and what is hidden. Workflow state, kept outside the
// log and applied at the time of use.
type ExclusionStore interface {
	ListExclusions(ctx context.Context) ([]entity.Exclusion, error)
	GetExclusion(ctx context.Context, id int64) (entity.Exclusion, error)
	AddExclusion(ctx context.Context, e entity.Exclusion) (int64, error)
	DeleteExclusion(ctx context.Context, id int64) error
	// ClearExclusionExpiry removes an exclusion's expiry in place.
	ClearExclusionExpiry(ctx context.Context, id int64) error
	ApproveExclusion(ctx context.Context, id int64, by string, at time.Time) error
	// UpdateExclusion sets an exclusion's reason and expiry in place (nil
	// expiry = never expires), recording event in the change history when
	// it is not empty.
	UpdateExclusion(ctx context.Context, id int64, reason string, expires *time.Time, event string) error
	// SetExclusionResolved records the addresses an FQDN target resolved to,
	// so a restart with DNS down still excludes them.
	SetExclusionResolved(ctx context.Context, id int64, addrs []string, at time.Time) error
}

// CoverageStore persists rule coverage and collector health (2.0 E6). Both
// are derived state kept outside the log: coverage is rewritten by every
// rebuild, and collector samples are pruned to the health window.
type CoverageStore interface {
	// RecordCoverage replaces the current counts with firings. Rows for
	// rules that no longer fire keep their last_fired time with zero counts,
	// and last_fired never moves backward.
	RecordCoverage(ctx context.Context, firings []entity.Firing) error
	// ListCoverage returns every rule and probe that has ever fired.
	ListCoverage(ctx context.Context) ([]entity.Firing, error)
	// AppendCollectorSample records one completed collection cycle.
	AppendCollectorSample(ctx context.Context, s entity.CollectorSample) error
	// ListCollectorSamples returns samples at or after since, oldest first.
	ListCollectorSamples(ctx context.Context, since time.Time) ([]entity.CollectorSample, error)
	// PruneCollectorSamples deletes samples older than before.
	PruneCollectorSamples(ctx context.Context, before time.Time) error
	// CollectorsForSubjects returns the distinct collector ids that wrote an
	// observation about any of subjects at or after since.
	CollectorsForSubjects(ctx context.Context, subjects []string, since time.Time) ([]string, error)
}

// Store is the full persistence surface handed to the app at startup.
type Store interface {
	CoverageStore
	ObservationLog
	EntityStore
	ConflictStore
	SecuritySuppressionStore
	ForgetStore
	AvailabilityStore
	MergeStore
	PrecedenceStore
	EventStore
	ExclusionStore
	// Backup writes a consistent snapshot of the database to destPath.
	Backup(ctx context.Context, destPath string) error
	Migrate(ctx context.Context) error
	Close() error
}
