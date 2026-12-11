package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

type fakeStore struct {
	snap   entity.Snapshot
	kv     map[string]string
	supps  []entity.SecuritySuppression
	events []entity.Event
}

func (f *fakeStore) LoadEntities(context.Context) (entity.Snapshot, error) { return f.snap, nil }
func (f *fakeStore) ListSecuritySuppressions(context.Context) ([]entity.SecuritySuppression, error) {
	return f.supps, nil
}
func (f *fakeStore) AppendEvents(_ context.Context, evs []entity.Event) error {
	f.events = append(f.events, evs...)
	return nil
}
func (f *fakeStore) SettingGet(_ context.Context, k string) (string, bool, error) {
	v, ok := f.kv[k]
	return v, ok, nil
}
func (f *fakeStore) SettingSet(_ context.Context, k, v string, _ bool) error {
	f.kv[k] = v
	return nil
}

func id(n int64) *int64 { return &n }

func TestEngineBaselineThenNewDevice(t *testing.T) {
	var mu sync.Mutex
	var got []Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var ev Event
		_ = json.Unmarshal(b, &ev)
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	}))
	defer srv.Close()

	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{
		Hosts:     []entity.Host{{ID: 1, StableID: "mac:aa", DisplayName: "known", IsExpected: true}},
		Addresses: []entity.Address{{IP: "10.0.0.1", HostID: id(1), State: entity.StateActive}},
	}}
	cfg := Config{Enabled: true, Kind: "webhook", URL: srv.URL, NewDevice: true, Offline: true, Online: true, IPChanged: true, Conflict: true}
	e := New(fs, cfg, nil)

	// First run seeds the baseline silently.
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("first run dispatched %d alerts, want 0 (silent baseline)", n)
	}

	// A new, unexpected device appears → exactly one new_device alert.
	fs.snap.Hosts = append(fs.snap.Hosts, entity.Host{ID: 2, StableID: "mac:bb", DisplayName: "newbie", DeviceClass: "computer"})
	fs.snap.Addresses = append(fs.snap.Addresses, entity.Address{IP: "10.0.0.2", HostID: id(2), State: entity.StateActive})
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Type != TypeNewDevice || got[0].Subject != "mac:bb" {
		t.Fatalf("after new device, alerts = %+v, want one new_device for mac:bb", got)
	}
}

func TestEngineRiskyService(t *testing.T) {
	var mu sync.Mutex
	var got []Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var ev Event
		_ = json.Unmarshal(b, &ev)
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	}))
	defer srv.Close()

	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{
		Hosts:     []entity.Host{{ID: 1, StableID: "mac:aa", DisplayName: "nas"}},
		Addresses: []entity.Address{{IP: "10.0.0.5", HostID: id(1), State: entity.StateActive}},
		Services:  []entity.Service{{HostID: id(1), Proto: "tcp", Port: 443}}, // not risky
	}}
	cfg := Config{Enabled: true, Kind: "webhook", URL: srv.URL, RiskyService: true}
	e := New(fs, cfg, nil)
	if err := e.Process(context.Background()); err != nil { // first run = silent baseline
		t.Fatal(err)
	}
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("baseline dispatched %d, want 0", n)
	}

	// Telnet appears on the host → one risky_service alert.
	fs.snap.Services = append(fs.snap.Services, entity.Service{HostID: id(1), Proto: "tcp", Port: 23})
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Type != TypeRiskyService || got[0].Subject != "mac:aa" {
		t.Fatalf("after telnet appears, alerts = %+v, want one risky_service for mac:aa", got)
	}
}

func TestEngineRiskyServiceSuppressed(t *testing.T) {
	var mu sync.Mutex
	var got []Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, Event{})
		mu.Unlock()
	}))
	defer srv.Close()

	// Telnet is present from the start but operator-suppressed → no alert ever.
	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{
		Hosts:     []entity.Host{{ID: 1, StableID: "mac:aa", DisplayName: "nas"}},
		Addresses: []entity.Address{{IP: "10.0.0.5", HostID: id(1), State: entity.StateActive}},
		Services:  []entity.Service{{HostID: id(1), Proto: "tcp", Port: 443}},
	}, supps: []entity.SecuritySuppression{{StableID: "mac:aa", Proto: "tcp", Port: 23}}}
	cfg := Config{Enabled: true, Kind: "webhook", URL: srv.URL, RiskyService: true}
	e := New(fs, cfg, nil)
	if err := e.Process(context.Background()); err != nil { // baseline
		t.Fatal(err)
	}
	fs.snap.Services = append(fs.snap.Services, entity.Service{HostID: id(1), Proto: "tcp", Port: 23})
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("suppressed telnet dispatched %d alerts, want 0", len(got))
	}
}

func TestEngineRiskyServiceSuppressionExpired(t *testing.T) {
	var mu sync.Mutex
	var got []Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, Event{})
		mu.Unlock()
	}))
	defer srv.Close()

	// Suppression exists but expired an hour ago → telnet must still alert.
	past := time.Now().UTC().Add(-time.Hour)
	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{
		Hosts:     []entity.Host{{ID: 1, StableID: "mac:aa", DisplayName: "nas"}},
		Addresses: []entity.Address{{IP: "10.0.0.5", HostID: id(1), State: entity.StateActive}},
		Services:  []entity.Service{{HostID: id(1), Proto: "tcp", Port: 443}},
	}, supps: []entity.SecuritySuppression{{StableID: "mac:aa", Proto: "tcp", Port: 23, ExpiresAt: &past}}}
	cfg := Config{Enabled: true, Kind: "webhook", URL: srv.URL, RiskyService: true}
	e := New(fs, cfg, nil)
	if err := e.Process(context.Background()); err != nil { // baseline
		t.Fatal(err)
	}
	fs.snap.Services = append(fs.snap.Services, entity.Service{HostID: id(1), Proto: "tcp", Port: 23})
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("expired suppression dispatched %d alerts, want 1", len(got))
	}
}

// TestEngineDisabledStillTracksState: detection is always-on, so a disabled
// engine still seeds/saves the baseline state (needed for the change history) —
// it just never dispatches to a webhook. The no-dispatch guarantee is covered by
// the URL-less config (no endpoint is ever contacted).
func TestEngineDisabledStillTracksState(t *testing.T) {
	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{
		Hosts: []entity.Host{{ID: 1, StableID: "mac:aa"}},
	}}
	e := New(fs, Config{Enabled: false}, nil)
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := fs.kv[stateKey]; !ok {
		t.Error("always-on detection should seed baseline state even when alerting is disabled")
	}
}

// TestEventHistoryPersistsWhenAlertingDisabled proves detection is always-on: a
// new device is recorded to the change history even with webhook alerting off.
func TestEventHistoryPersistsWhenAlertingDisabled(t *testing.T) {
	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{
		Hosts: []entity.Host{{ID: 1, StableID: "mac:aa", DisplayName: "known"}},
	}}
	// Alerting explicitly OFF (no URL, Enabled false).
	e := New(fs, Config{Enabled: false}, nil)

	// First run seeds a silent baseline — no events.
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fs.events) != 0 {
		t.Fatalf("first run should seed silently, got %d events", len(fs.events))
	}

	// A brand-new device appears.
	fs.snap.Hosts = append(fs.snap.Hosts, entity.Host{ID: 2, StableID: "mac:bb", DisplayName: "newbie"})
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fs.events) != 1 {
		t.Fatalf("expected 1 recorded event with alerting off, got %d", len(fs.events))
	}
	if fs.events[0].Kind != TypeNewDevice || fs.events[0].StableID != "mac:bb" {
		t.Fatalf("unexpected event: %+v", fs.events[0])
	}
}

// A no-alert host never alerts: not when it appears, goes offline, changes
// address, opens a risky port, or is the subject of a conflict. Its changes
// still reach the event history; a host without an exclusion alerts as before.
func TestNoAlertHostNeverAlerts(t *testing.T) {
	var mu sync.Mutex
	var got []Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var ev Event
		_ = json.Unmarshal(b, &ev)
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	}))
	defer srv.Close()

	quiet := entity.Host{ID: 1, StableID: "mac:00:00:5e:00:53:01", Ignored: true,
		Exclusion: &entity.ExclusionMark{ID: 1, Reach: entity.ReachNoAlert}}
	loud := entity.Host{ID: 2, StableID: "mac:00:00:5e:00:53:02"}
	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{
		Hosts:      []entity.Host{quiet, loud},
		Interfaces: []entity.Interface{{HostID: 1, MAC: "00:00:5e:00:53:01"}, {HostID: 2, MAC: "00:00:5e:00:53:02"}},
		Addresses: []entity.Address{
			{IP: "192.0.2.1", HostID: id(1), State: entity.StateActive},
			{IP: "192.0.2.2", HostID: id(2), State: entity.StateActive},
		},
	}}
	cfg := Config{Enabled: true, Kind: "webhook", URL: srv.URL, NewDevice: true, Offline: true, Online: true, IPChanged: true, Conflict: true, RiskyService: true}
	e := New(fs, cfg, nil)
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Both hosts change address, open telnet, and get a conflict.
	fs.snap.Addresses = []entity.Address{
		{IP: "192.0.2.11", HostID: id(1), State: entity.StateActive},
		{IP: "192.0.2.12", HostID: id(2), State: entity.StateActive},
	}
	fs.snap.Services = []entity.Service{{HostID: id(1), Proto: "tcp", Port: 23}, {HostID: id(2), Proto: "tcp", Port: 23}}
	fs.snap.Conflicts = []entity.Conflict{{Subject: "00:00:5e:00:53:01", Attribute: "hostname", ValueA: "a", ValueB: "b"},
		{Subject: "00:00:5e:00:53:02", Attribute: "hostname", ValueA: "a", ValueB: "b"}}
	// A third host appears already excluded.
	fs.snap.Hosts = append(fs.snap.Hosts, entity.Host{ID: 3, StableID: "mac:00:00:5e:00:53:03", Ignored: true})
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	kinds := map[string]bool{}
	for _, ev := range got {
		if ev.Subject == quiet.StableID || ev.Subject == "00:00:5e:00:53:01" || ev.Subject == "mac:00:00:5e:00:53:03" {
			t.Errorf("a no-alert host alerted: %+v", ev)
		}
		kinds[ev.Type] = true
	}
	for _, k := range []string{TypeIPChanged, TypeRiskyService, TypeConflict} {
		if !kinds[k] {
			t.Errorf("the unexcluded host raised no %s alert; got %+v", k, got)
		}
	}
	recorded := false
	for _, ev := range fs.events {
		if ev.StableID == quiet.StableID && ev.Kind == TypeIPChanged {
			recorded = true
		}
	}
	if !recorded {
		t.Error("the no-alert host's address change is missing from the event history")
	}
}

// What a device is, as the history records it (2.0 U4): a change of kind,
// model, operating system or name is an event with the old and new value,
// never sent to the webhook. A state saved before these were kept reports
// nothing on the first run after the upgrade, and a value that goes empty
// is not a change.
func TestDeviceChangesReachTheHistoryOnly(t *testing.T) {
	var hooks int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hooks++ }))
	defer srv.Close()
	host := entity.Host{ID: 1, StableID: "mac:00:00:5e:00:53:10", DisplayName: "store-01", DeviceClass: "nas", Model: "ES-410", OSGuess: "Linux"}
	fs := &fakeStore{kv: map[string]string{}, snap: entity.Snapshot{
		Hosts:     []entity.Host{host},
		Addresses: []entity.Address{{IP: "192.0.2.10", HostID: id(1), State: entity.StateActive}},
	}}
	// A state from before 2.0 U4: the host is known, its attributes are not.
	old, _ := json.Marshal(state{Hosts: map[string]hostState{host.StableID: {Online: true, IP: "192.0.2.10"}}})
	fs.kv[stateKey] = string(old)
	e := New(fs, Config{Enabled: true, Kind: "webhook", URL: srv.URL, NewDevice: true, Offline: true, Online: true, IPChanged: true}, nil)
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fs.events) != 0 {
		t.Fatalf("upgrade run recorded %+v, want nothing", fs.events)
	}

	fs.snap.Hosts[0].DeviceClass = "camera"
	fs.snap.Hosts[0].DisplayName = "Hall camera"
	fs.snap.Hosts[0].OSVersion = "6.1"
	fs.snap.Hosts[0].Model = ""
	if err := e.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[string][2]string{}
	for _, ev := range fs.events {
		got[ev.Kind] = [2]string{ev.Old, ev.New}
	}
	want := map[string][2]string{
		entity.EventKindChanged: {"nas", "camera"},
		entity.EventNameChanged: {"store-01", "Hall camera"},
		entity.EventOSChanged:   {"Linux", "Linux 6.1"},
	}
	if len(got) != len(want) {
		t.Fatalf("events %+v, want %v", fs.events, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	if hooks != 0 {
		t.Errorf("%d webhooks for device changes, want 0", hooks)
	}
}
