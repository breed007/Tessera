// Package alert detects reconciliation deltas and does two things with them.
// After each rebuild it diffs the entity snapshot against the previously-seen
// state and, on a transition (not every cycle, so it can't flap):
//
//   - ALWAYS persists the change to the append-only event history (the Activity
//     feed + the incremental-sync cursor for API consumers), independent of
//     whether webhook alerting is configured; and
//   - dispatches the operator-enabled subset to a webhook (generic JSON, Slack,
//     Discord, or ntfy) when alerting is on.
//
// The very first run seeds a silent baseline so existing devices neither fire
// alerts nor flood the history all at once.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/portrisk"
)

// Event types.
const (
	TypeNewDevice    = "new_device"
	TypeOffline      = "device_offline"
	TypeOnline       = "device_online"
	TypeIPChanged    = "ip_changed"
	TypeConflict     = "conflict"
	TypeRiskyService = "risky_service"
)

const stateKey = "alert.state"

// Event is one notification-worthy change.
type Event struct {
	Type    string    `json:"type"`
	Title   string    `json:"title"`
	Message string    `json:"message"`
	Subject string    `json:"subject"`
	At      time.Time `json:"at"`
	Old     string    `json:"old,omitempty"` // prior value where meaningful (e.g. old IP)
	New     string    `json:"new,omitempty"` // new value
}

// Config is the alerting configuration (assembled from settings + the secret URL).
type Config struct {
	Enabled      bool
	Kind         string // webhook | slack | discord | ntfy
	URL          string // destination (webhook/ntfy topic URL); secret-sourced
	NewDevice    bool
	Offline      bool
	Online       bool
	IPChanged    bool
	Conflict     bool
	RiskyService bool
}

func (c Config) wants(t string) bool {
	switch t {
	case TypeNewDevice:
		return c.NewDevice
	case TypeOffline:
		return c.Offline
	case TypeOnline:
		return c.Online
	case TypeIPChanged:
		return c.IPChanged
	case TypeConflict:
		return c.Conflict
	case TypeRiskyService:
		return c.RiskyService
	}
	return false
}

// Store is the narrow persistence the engine needs.
type Store interface {
	LoadEntities(ctx context.Context) (entity.Snapshot, error)
	SettingGet(ctx context.Context, key string) (string, bool, error)
	SettingSet(ctx context.Context, key, value string, isSecret bool) error
	ListSecuritySuppressions(ctx context.Context) ([]entity.SecuritySuppression, error)
	AppendEvents(ctx context.Context, events []entity.Event) error
}

// Engine diffs snapshots and dispatches alerts.
type Engine struct {
	store Store
	cfg   Config
	log   *slog.Logger
	httpc *http.Client
	hold  AbsenceHold
	// catchUp is the gap between two runs after which the offline reports
	// found are sent as one summary (SetCatchUp).
	catchUp time.Duration
	now     func() time.Time
}

// DefaultCatchUp is the gap between runs past which offline reports are
// summarized: the collector-health window, beyond which no hold can apply.
const DefaultCatchUp = 48 * time.Hour

// SetCatchUp sets how long a gap between runs (daemon downtime, or the clock
// jumping forward) makes the next run a catch-up: every device it finds
// offline is recorded with its own event as usual, but the webhook gets one
// summary, not one notification per device (2.0 B1). A gap that long ends
// every collector-health hold at once, so the devices a collapse was holding
// would otherwise each be announced, though none of them left just now. Pass
// the collector-health window. Zero or less turns it off.
func (e *Engine) SetCatchUp(d time.Duration) { e.catchUp = d }

// SetClock replaces the time source the catch-up rule reads. Tests use it.
func (e *Engine) SetClock(now func() time.Time) { e.now = now }

// AbsenceHold reports whether a host that has just gone offline must not be
// reported as offline yet, because the only collectors that would have seen it
// are in collapse (2.0 E6). The host keeps its last state until the hold ends.
type AbsenceHold func(ctx context.Context, snap entity.Snapshot, h entity.Host) bool

// SetAbsenceHold installs the collapse guard. Nil holds nothing.
func (e *Engine) SetAbsenceHold(h AbsenceHold) { e.hold = h }

func New(store Store, cfg Config, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	return &Engine{store: store, cfg: cfg, log: log, httpc: &http.Client{Timeout: 10 * time.Second},
		catchUp: DefaultCatchUp, now: time.Now}
}

type hostState struct {
	Online bool   `json:"online"`
	IP     string `json:"ip"`
	// Held marks a host kept online here while its offline report is held
	// back (AbsenceHold). When the hold ends and the host is still gone, its
	// offline is recorded as usual but dispatched in one summary with the
	// others released at the same time.
	Held bool `json:"held,omitempty"`
	// Released marks a host whose held offline was reported when the hold
	// ended. If it comes back, its return is summarized with the others that
	// return at the same time: a network that comes back after a collapse
	// was accepted sends one notification, not one per device.
	Released bool `json:"released,omitempty"`
	// What the device is, as last recorded, for the history's change events
	// (2.0 U4). Attrs is false in a state saved before these were kept, so
	// the first run after an upgrade records them without reporting every
	// device as changed.
	Attrs bool   `json:"attrs,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Model string `json:"model,omitempty"`
	OS    string `json:"os,omitempty"`
	Name  string `json:"name,omitempty"`
}

// attrs fills in what the device is from the host.
func (hs hostState) attrs(h entity.Host) hostState {
	hs.Attrs = true
	hs.Kind, hs.Model, hs.Name = h.DeviceClass, h.Model, h.DisplayName
	hs.OS = strings.TrimSpace(h.OSGuess + " " + h.OSVersion)
	return hs
}

// changes lists the history events for what the device is: its kind, model,
// operating system and name. A value that became empty is not reported:
// evidence aging out is not a change to the device.
func (hs hostState) changes(old hostState, subject, name string, at time.Time) []Event {
	if !old.Attrs {
		return nil
	}
	var out []Event
	add := func(kind, what, from, to string) {
		if to == "" || to == from {
			return
		}
		msg := fmt.Sprintf("%s: %s is now %s", name, what, to)
		if from != "" {
			msg = fmt.Sprintf("%s: %s changed from %s to %s", name, what, from, to)
		}
		out = append(out, Event{Type: kind, Title: "Device changed", Message: msg, Subject: subject, At: at, Old: from, New: to})
	}
	add(entity.EventKindChanged, "kind", old.Kind, hs.Kind)
	add(entity.EventModelChanged, "model", old.Model, hs.Model)
	add(entity.EventOSChanged, "operating system", old.OS, hs.OS)
	add(entity.EventNameChanged, "name", old.Name, hs.Name)
	return out
}

type state struct {
	// LastRun is when the state was last saved, for the catch-up rule.
	LastRun   time.Time            `json:"last_run,omitempty"`
	Hosts     map[string]hostState `json:"hosts"`
	Conflicts map[string]bool      `json:"conflicts"`
	Risky     map[string]bool      `json:"risky"` // "<stable_id>\x1f<proto>/<port>" seen risky services
}

// Process diffs the current entity layer against the last-seen state, persists
// every detected change to the event history, and dispatches the enabled subset
// to the webhook when alerting is configured. Detection always runs so the
// Activity feed works even with alerting off.
func (e *Engine) Process(ctx context.Context) error {
	snap, err := e.store.LoadEntities(ctx)
	if err != nil {
		return err
	}
	prev, firstRun, err := e.loadState(ctx)
	if err != nil {
		return err
	}
	// Operator-suppressed (accepted-risk) findings don't fire risky-service alerts.
	supps, err := e.store.ListSecuritySuppressions(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	suppressed := map[string]bool{}
	for _, sp := range supps {
		if sp.Active(now) { // expired suppressions don't apply (the finding re-alerts)
			suppressed[fmt.Sprintf("%s\x1f%s/%d", sp.StableID, sp.Proto, sp.Port)] = true
		}
	}

	// Index addresses by host so we can compute online + primary IP.
	type acc struct {
		online bool
		ip     string
	}
	byHost := map[int64]*acc{}
	for _, a := range snap.Addresses {
		if a.HostID == nil {
			continue
		}
		h := byHost[*a.HostID]
		if h == nil {
			h = &acc{}
			byHost[*a.HostID] = h
		}
		active := a.State == entity.StateActive
		if active && (h.ip == "" || !h.online) {
			h.ip = a.IP // prefer an active address as the primary
		} else if h.ip == "" {
			h.ip = a.IP
		}
		if active {
			h.online = true
		}
	}

	// A catch-up run, after a gap no hold survives: its offline reports are
	// summarized like the ones a hold releases.
	ran := e.now().UTC()
	catchUp := e.catchUp > 0 && !prev.LastRun.IsZero() && ran.Sub(prev.LastRun) > e.catchUp
	if catchUp {
		e.log.Info("first run after a long gap; devices found offline are notified as one summary", "gap", ran.Sub(prev.LastRun).Round(time.Minute))
	}
	cur := state{LastRun: ran, Hosts: map[string]hostState{}, Conflicts: map[string]bool{}, Risky: map[string]bool{}}
	hostByID := map[int64]entity.Host{}
	for _, h := range snap.Hosts {
		hostByID[h.ID] = h
	}
	quiet := quietSubjects(snap)
	var events []Event
	held := 0
	released := map[string]bool{} // subjects whose held offline is reported now
	caught := map[string]bool{}   // subjects found offline by a catch-up run
	returned := map[string]bool{} // subjects back online after a released offline
	for _, host := range snap.Hosts {
		a := byHost[host.ID]
		hs := hostState{}
		if a != nil {
			hs = hostState{Online: a.online, IP: a.ip}
		}
		hs = hs.attrs(host)
		cur.Hosts[host.StableID] = hs
		if firstRun {
			continue
		}
		old, known := prev.Hosts[host.StableID]
		name := host.DisplayName
		if name == "" {
			name = host.StableID
		}
		switch {
		case !known:
			if !host.IsExpected && !host.Ignored {
				events = append(events, Event{TypeNewDevice, "New device", fmt.Sprintf("🆕 New device: %s%s%s", name, ipSuffix(hs.IP), descSuffix(host)), host.StableID, host.FirstSeen, "", ""})
			}
		default:
			if old.Online && !hs.Online && e.hold != nil && e.hold(ctx, snap, host) {
				// Absence during a collector collapse is not a departure: no
				// event, no alert, and the host stays online in the state so
				// the offline is reported if the hold ends and it is still
				// gone, and no spurious "back online" if it returns.
				hs = old.attrs(host)
				hs.Held = true
				cur.Hosts[host.StableID] = hs
				held++
			} else if old.Online && !hs.Online {
				at := time.Now()
				if old.Held || catchUp {
					// The hold ended, or the gap did: the device left when
					// it was last seen, not now.
					if old.Held {
						released[host.StableID] = true
					} else {
						caught[host.StableID] = true
					}
					hs.Released = true
					cur.Hosts[host.StableID] = hs
					if !host.LastSeen.IsZero() && host.LastSeen.Before(at) {
						at = host.LastSeen
					}
				}
				events = append(events, Event{TypeOffline, "Device offline", fmt.Sprintf("🔴 Offline: %s%s", name, ipSuffix(old.IP)), host.StableID, at, "online", "offline"})
			} else if !old.Online && hs.Online {
				events = append(events, Event{TypeOnline, "Device online", fmt.Sprintf("🟢 Back online: %s%s", name, ipSuffix(hs.IP)), host.StableID, time.Now(), "offline", "online"})
				if old.Released {
					returned[host.StableID] = true
				}
			} else if !hs.Online && old.Released {
				hs.Released = true
				cur.Hosts[host.StableID] = hs
			}
			events = append(events, hs.changes(old, host.StableID, name, time.Now())...)
			if old.IP != "" && hs.IP != "" && old.IP != hs.IP {
				events = append(events, Event{TypeIPChanged, "IP changed", fmt.Sprintf("🔀 %s: IP changed %s → %s", name, old.IP, hs.IP), host.StableID, time.Now(), old.IP, hs.IP})
			}
		}
	}

	for _, c := range snap.Conflicts {
		key := c.Subject + "\x1f" + c.Attribute
		cur.Conflicts[key] = true
		if !firstRun && !prev.Conflicts[key] {
			events = append(events, Event{TypeConflict, "Conflict", fmt.Sprintf("⚠️ Conflict on %s · %s: %q vs %q", c.Subject, c.Attribute, c.ValueA, c.ValueB), c.Subject, time.Now(), c.ValueA, c.ValueB})
		}
	}

	for _, sv := range snap.Services {
		if sv.HostID == nil {
			continue
		}
		host, ok := hostByID[*sv.HostID]
		if !ok || host.Ignored || !portrisk.Reviewable(host.DeviceClass, host.SuspectedDecoy) {
			continue
		}
		risk, risky := portrisk.Classify(sv.Port)
		if !risky {
			continue
		}
		key := fmt.Sprintf("%s\x1f%s/%d", host.StableID, sv.Proto, sv.Port)
		if suppressed[key] {
			continue // operator accepted this risk — don't track or alert (unsuppress re-surfaces it)
		}
		cur.Risky[key] = true
		if !firstRun && !prev.Risky[key] {
			name := host.DisplayName
			if name == "" {
				name = host.StableID
			}
			ip := ""
			if a := byHost[host.ID]; a != nil {
				ip = a.ip
			}
			events = append(events, Event{TypeRiskyService, "Risky service",
				fmt.Sprintf("🛡️ %s on %s%s: %s/%d — %s", risk.Severity, name, ipSuffix(ip), sv.Proto, sv.Port, risk.Why), host.StableID, time.Now(), "", fmt.Sprintf("%s/%d", sv.Proto, sv.Port)})
		}
	}

	// Log the hold when it starts, when the set of held devices changes and
	// when it ends, not on every run: a hold can last hours, and a line every
	// 30 s for the whole of it buries the rest of the journal. The set, not
	// the count, decides: one device returning while another is held in the
	// same run leaves the count alone but is still a different hold.
	wasHeld := 0
	setChanged := false
	for sid, hs := range prev.Hosts {
		if hs.Held {
			wasHeld++
			if !cur.Hosts[sid].Held {
				setChanged = true
			}
		}
	}
	if held != wasHeld {
		setChanged = true
	}
	switch {
	case held > 0 && setChanged:
		e.log.Info("offline held: the collectors that saw these devices are collapsed, unreachable or just recovered", "hosts", held, "was", wasHeld)
	case held == 0 && wasHeld > 0 && !firstRun:
		e.log.Info("offline hold ended", "hosts", wasHeld, "still_offline", len(released))
	}
	if !firstRun && len(events) > 0 {
		// Deterministic order so a burst reads sensibly.
		sort.SliceStable(events, func(i, j int) bool { return events[i].Type < events[j].Type })

		// Always record the change history (Activity feed + consumer sync), even
		// when webhook alerting is off.
		causes := map[string]string{}
		for sub := range released {
			causes[sub+"\x1f"+TypeOffline] = entity.EventCauseHeld
		}
		for sub := range caught {
			causes[sub+"\x1f"+TypeOffline] = entity.EventCauseCatchUp
		}
		for sub := range returned {
			causes[sub+"\x1f"+TypeOnline] = entity.EventCauseReturned
		}
		if err := e.store.AppendEvents(ctx, toEntityEvents(events, causes)); err != nil {
			e.log.Warn("event history persist failed", "err", err)
		}

		// Dispatch the enabled subset to the webhook, when configured.
		if e.cfg.Enabled && strings.TrimSpace(e.cfg.URL) != "" {
			dispatched, summarized, gone, back := 0, 0, 0, 0
			for _, ev := range events {
				if !e.cfg.wants(ev.Type) || quiet[ev.Subject] {
					continue
				}
				if released[ev.Subject] && ev.Type == TypeOffline {
					summarized++
					continue
				}
				if caught[ev.Subject] && ev.Type == TypeOffline {
					gone++
					continue
				}
				if returned[ev.Subject] && ev.Type == TypeOnline {
					back++
					continue
				}
				if err := Notify(ctx, e.httpc, e.cfg.Kind, e.cfg.URL, ev); err != nil {
					e.log.Warn("alert dispatch failed", "type", ev.Type, "err", err)
				}
				dispatched++
			}
			for _, ev := range []Event{releasedSummary(summarized), catchUpSummary(gone), returnedSummary(back)} {
				if ev.Type == "" {
					continue
				}
				if err := Notify(ctx, e.httpc, e.cfg.Kind, e.cfg.URL, ev); err != nil {
					e.log.Warn("alert dispatch failed", "type", ev.Type, "err", err)
				}
				dispatched++
			}
			if dispatched > 0 {
				e.log.Info("alerts dispatched", "count", dispatched)
			}
		}
	}
	return e.saveState(ctx, cur)
}

// releasedSummary is the one notification sent for the devices whose held
// offline reports end together, when a collector's smaller count is accepted
// or its recovery grace runs out. Each device still has its own event in the
// history.
func releasedSummary(n int) Event {
	if n == 0 {
		return Event{}
	}
	return Event{Type: TypeOffline, Title: "Devices offline",
		Message: fmt.Sprintf("🔴 Offline: %s that a collector stopped reporting while it was collapsed or unreachable. They were held back and are still gone; the change history lists each one.", devices(n)),
		At:      time.Now(), Old: "online", New: "offline"}
}

// catchUpSummary is the one notification sent for the devices a catch-up run
// finds offline (SetCatchUp). Each device still has its own event in the
// history.
func catchUpSummary(n int) Event {
	if n == 0 {
		return Event{}
	}
	return Event{Type: TypeOffline, Title: "Devices offline",
		Message: fmt.Sprintf("🔴 Offline: %s found gone after a long gap without a check (Tessera was stopped, or the clock jumped forward). The change history lists each one.", devices(n)),
		At:      time.Now(), Old: "online", New: "offline"}
}

// returnedSummary is the one notification sent for devices that come back
// after their held offline was reported, typically a network returning after
// its smaller size was accepted.
func returnedSummary(n int) Event {
	if n == 0 {
		return Event{}
	}
	return Event{Type: TypeOnline, Title: "Devices back online",
		Message: fmt.Sprintf("🟢 Back online: %s reported offline together earlier. The change history lists each one.", devices(n)),
		At:      time.Now(), Old: "offline", New: "online"}
}

func devices(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

func (e *Engine) loadState(ctx context.Context) (state, bool, error) {
	v, ok, err := e.store.SettingGet(ctx, stateKey)
	if err != nil {
		return state{}, false, err
	}
	if !ok || v == "" {
		return state{Hosts: map[string]hostState{}, Conflicts: map[string]bool{}}, true, nil
	}
	var s state
	if err := json.Unmarshal([]byte(v), &s); err != nil {
		// Corrupt state → reseed silently rather than spam.
		return state{Hosts: map[string]hostState{}, Conflicts: map[string]bool{}}, true, nil
	}
	if s.Hosts == nil {
		s.Hosts = map[string]hostState{}
	}
	if s.Conflicts == nil {
		s.Conflicts = map[string]bool{}
	}
	if s.Risky == nil {
		s.Risky = map[string]bool{}
	}
	return s, false, nil
}

func (e *Engine) saveState(ctx context.Context, s state) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return e.store.SettingSet(ctx, stateKey, string(b), false)
}

// toEntityEvents maps detected alert events to the persisted change-history shape.
// quietSubjects is every subject a no-alert (or hidden) exclusion covers: the
// host's stable id and each of its MACs and addresses, so a conflict about one
// of its interfaces stays quiet too. Their changes are still recorded in the
// event history; they are never dispatched. Host.Ignored is set by the
// exclusion registry when the snapshot is read.
func quietSubjects(snap entity.Snapshot) map[string]bool {
	quiet := map[string]bool{}
	ids := map[int64]bool{}
	for _, h := range snap.Hosts {
		if h.Ignored {
			ids[h.ID] = true
			quiet[h.StableID] = true
		}
	}
	for _, i := range snap.Interfaces {
		if ids[i.HostID] {
			quiet[i.MAC] = true
		}
	}
	for _, a := range snap.Addresses {
		if a.HostID != nil && ids[*a.HostID] {
			quiet[a.IP] = true
		}
	}
	return quiet
}

// toEntityEvents converts events for the history. causes maps
// "<subject>\x1f<type>" to why the event was reported together with others,
// so the changes view can show a group as one item (2.0 U4).
func toEntityEvents(evs []Event, causes map[string]string) []entity.Event {
	out := make([]entity.Event, 0, len(evs))
	for _, e := range evs {
		out = append(out, entity.Event{At: e.At, Kind: e.Type, StableID: e.Subject, Message: e.Message, Old: e.Old, New: e.New,
			Cause: causes[e.Subject+"\x1f"+e.Type]})
	}
	return out
}

func ipSuffix(ip string) string {
	if ip == "" {
		return ""
	}
	return " (" + ip + ")"
}

func descSuffix(h entity.Host) string {
	d := h.Model
	if d == "" {
		d = h.DeviceClass
	}
	if d == "" {
		return ""
	}
	return " — " + d
}

// Notify formats and sends one event to the destination, shaped per kind.
func Notify(ctx context.Context, httpc *http.Client, kind, url string, ev Event) error {
	if httpc == nil {
		httpc = &http.Client{Timeout: 10 * time.Second}
	}
	var (
		body        []byte
		contentType = "application/json"
		headers     = map[string]string{}
	)
	switch kind {
	case "slack":
		body, _ = json.Marshal(map[string]string{"text": ev.Message})
	case "discord":
		body, _ = json.Marshal(map[string]string{"content": ev.Message})
	case "ntfy":
		body = []byte(ev.Message)
		contentType = "text/plain"
		headers["Title"] = "Tessera — " + ev.Title
	default: // generic webhook
		body, _ = json.Marshal(ev)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("alert endpoint returned %d", resp.StatusCode)
	}
	return nil
}
