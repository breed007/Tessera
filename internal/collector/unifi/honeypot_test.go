package unifi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// A synthetic rest/setting response in the older shape measured on the QA
// controller (see settingSectionDTO): other sections around the "ips" one,
// which carries the honeypot list.
const settingsJSON = `{"meta":{"rc":"ok"},"data":[
  {"key":"mgmt","led_enabled":true},
  {"key":"ips","ips_mode":"ips","honeypot_enabled":true,
   "honeypot":[{"ip_address":"192.0.2.77","network_id":"net-iot","version":"v4"}]}
]}`

// The same honeypot in the newer shape (see settingSectionDTO): the "ips"
// section no longer has a honeypot key, and a "device_guard" section lists
// the decoy beside fields Tessera does not read.
const settingsDeviceGuardJSON = `{"meta":{"rc":"ok"},"data":[
  {"key":"mgmt","led_enabled":true},
  {"key":"ips","ips_mode":"ips","enabled_networks":["net-lan"],"dns_filtering":false},
  {"key":"device_guard","enabled":true,"enabled_at":1700000000,"auto_release_hours":24,
   "learning_until":0,"network_ids":["net-iot"],"network_mode":"selected","response":"alert",
   "decoys":[{"ip_address":"192.0.2.77","network_id":"net-iot","state":"example","version":"v4"}]}
]}`

func TestParseHoneypots(t *testing.T) {
	sections, err := decodeSettingSections([]byte(settingsJSON))
	if err != nil {
		t.Fatal(err)
	}
	hps, found := parseHoneypots(sections)
	if !found {
		t.Fatal("the ips section was not found")
	}
	if len(hps) != 1 || hps[0].Addr != netip.MustParseAddr("192.0.2.77") || !hps[0].Enabled || hps[0].NetworkID != "net-iot" {
		t.Fatalf("got %+v", hps)
	}

}

// Only an explicit list is an answer. A missing ips section, or an ips
// section whose honeypot key is missing or null, is "unknown" and must keep
// the stored exclusions; only an explicit empty list means "none".
func TestOnlyAnExplicitListIsAnAnswer(t *testing.T) {
	cases := map[string]struct {
		body  string
		found bool
	}{
		"no ips section":       {`{"data":[{"key":"mgmt"}]}`, false},
		"honeypot key missing": {`{"data":[{"key":"ips","honeypot_enabled":true}]}`, false},
		"honeypot null":        {`{"data":[{"key":"ips","honeypot_enabled":true,"honeypot":null}]}`, false},
		"explicit empty list":  {`{"data":[{"key":"ips","honeypot_enabled":true,"honeypot":[]}]}`, true},

		"device_guard without decoys":     {`{"data":[{"key":"ips"},{"key":"device_guard","enabled":true}]}`, false},
		"device_guard decoys null":        {`{"data":[{"key":"device_guard","enabled":true,"decoys":null}]}`, false},
		"device_guard explicit empty":     {`{"data":[{"key":"device_guard","enabled":true,"decoys":[]}]}`, true},
		"decoys key in another section":   {`{"data":[{"key":"mgmt","decoys":[{"ip_address":"192.0.2.79"}]}]}`, false},
		"honeypot key in another section": {`{"data":[{"key":"mgmt","honeypot":[{"ip_address":"192.0.2.79"}]}]}`, false},
	}
	for name, tc := range cases {
		sections, err := decodeSettingSections([]byte(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		hps, found := parseHoneypots(sections)
		if found != tc.found || len(hps) != 0 {
			t.Errorf("%s: found=%v hps=%v, want found=%v", name, found, hps, tc.found)
		}
	}
}

// A controller updated to the newer shape still declares its honeypot: the
// device_guard decoys are read as the ips honeypot list was.
func TestParseDeviceGuardDecoys(t *testing.T) {
	sections, err := decodeSettingSections([]byte(settingsDeviceGuardJSON))
	if err != nil {
		t.Fatal(err)
	}
	hps, found := parseHoneypots(sections)
	if !found {
		t.Fatal("the device_guard decoys were not read as a honeypot list")
	}
	if len(hps) != 1 || hps[0].Addr != netip.MustParseAddr("192.0.2.77") || !hps[0].Enabled || hps[0].NetworkID != "net-iot" {
		t.Fatalf("got %+v", hps)
	}

	off, err := decodeSettingSections([]byte(`{"data":[{"key":"device_guard","enabled":false,"decoys":[{"ip_address":"192.0.2.78"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	hps, _ = parseHoneypots(off)
	if len(hps) != 1 || hps[0].Enabled {
		t.Fatalf("a decoy with device_guard off must still be returned for exclusion, not shown: %+v", hps)
	}
}

// A response carrying both shapes is read as their union; an address in both
// is listed once, and shown if either section has the feature on.
func TestBothShapesAreUnited(t *testing.T) {
	body := `{"data":[
	  {"key":"ips","honeypot_enabled":false,"honeypot":[{"ip_address":"192.0.2.77"},{"ip_address":"192.0.2.80"}]},
	  {"key":"device_guard","enabled":true,"decoys":[{"ip_address":"192.0.2.77"},{"ip_address":"198.51.100.9"}]}]}`
	sections, err := decodeSettingSections([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	hps, found := parseHoneypots(sections)
	if !found || len(hps) != 3 {
		t.Fatalf("found=%v hps=%+v, want three addresses", found, hps)
	}
	want := map[string]bool{"192.0.2.77": true, "192.0.2.80": false, "198.51.100.9": true}
	for _, h := range hps {
		if en, ok := want[h.Addr.String()]; !ok || en != h.Enabled {
			t.Errorf("%s enabled=%v, want %v (listed: %v)", h.Addr, h.Enabled, en, ok)
		}
	}
}

func TestDisabledHoneypotIsExcludedButNotShown(t *testing.T) {
	sections, err := decodeSettingSections([]byte(`{"data":[{"key":"ips","honeypot_enabled":false,"honeypot":[{"ip_address":"192.0.2.78"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	hps, _ := parseHoneypots(sections)
	if len(hps) != 1 || hps[0].Enabled {
		t.Fatalf("a disabled honeypot must still be returned for exclusion: %+v", hps)
	}
	if es := mapHoneypots(hps); len(es) != 0 {
		t.Errorf("a disabled honeypot was shown as a decoy: %+v", es)
	}
}

func TestHoneypotIsShownAsADecoy(t *testing.T) {
	es := mapHoneypots([]Honeypot{{Addr: netip.MustParseAddr("192.0.2.77"), Enabled: true}})
	e := findEmit(es, observation.AttrDeviceClass, "192.0.2.77")
	if e == nil || e.value != deviceclass.Decoy || e.subjectType != observation.SubjectIPv4 {
		t.Fatalf("decoy class: %+v", e)
	}
	if !deviceclass.IsCanonical(e.value) {
		t.Error("decoy is not in the vocabulary")
	}
}

type recordingSync struct {
	mu    sync.Mutex
	calls [][]Honeypot
}

func (r *recordingSync) SyncHoneypots(_ context.Context, hps []Honeypot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, hps)
	return nil
}

type countingAppender struct {
	mu   sync.Mutex
	obs  []observation.Observation
	sync *recordingSync
	// syncedFirst is false if any observation was written before the sync.
	syncedFirst bool
}

func (c *countingAppender) Append(_ context.Context, o observation.Observation) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.obs) == 0 {
		c.sync.mu.Lock()
		c.syncedFirst = len(c.sync.calls) > 0
		c.sync.mu.Unlock()
	}
	c.obs = append(c.obs, o)
	return int64(len(c.obs)), nil
}

func controllerServer(t *testing.T, settingsStatus *int) *httptest.Server {
	t.Helper()
	return controllerServerWith(t, settingsStatus, settingsJSON)
}

func controllerServerWith(t *testing.T, settingsStatus *int, settingsBody string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/s/default/rest/setting", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the poller sent a %s; it must only read", r.Method)
		}
		if *settingsStatus != http.StatusOK {
			w.WriteHeader(*settingsStatus)
			return
		}
		_, _ = w.Write([]byte(settingsBody))
	})
	empty := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`)) }
	mux.HandleFunc("/api/s/default/stat/sta", empty)
	mux.HandleFunc("/api/s/default/stat/device", empty)
	mux.HandleFunc("/api/s/default/rest/networkconf", empty)
	return httptest.NewServer(mux)
}

// The poll syncs the honeypot exclusions before it writes any observation,
// signals FirstPoll, and shows the decoy.
func TestPollSyncsHoneypotsFirst(t *testing.T) {
	for name, body := range map[string]string{"ips honeypot": settingsJSON, "device_guard decoys": settingsDeviceGuardJSON} {
		t.Run(name, func(t *testing.T) { testPollSyncsHoneypotsFirst(t, body) })
	}
}

func testPollSyncsHoneypotsFirst(t *testing.T, body string) {
	status := http.StatusOK
	srv := controllerServerWith(t, &status, body)
	defer srv.Close()
	p, err := NewPoller(Config{BaseURL: srv.URL, Auth: Auth{APIKey: "test"}}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	rs := &recordingSync{}
	p.SetHoneypotSync(rs)
	app := &countingAppender{sync: rs}
	sink := observation.NewSink("unifi", app)

	if err := p.pollOnce(context.Background(), sink); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.FirstPoll():
	default:
		t.Fatal("FirstPoll was not signaled after the first poll")
	}
	if len(rs.calls) != 1 || len(rs.calls[0]) != 1 || rs.calls[0][0].Addr != netip.MustParseAddr("192.0.2.77") {
		t.Fatalf("sync calls: %+v", rs.calls)
	}
	if !app.syncedFirst {
		t.Error("an observation was written before the honeypot exclusions were synced")
	}
	decoy := false
	for _, o := range app.obs {
		decoy = decoy || (o.Subject == "192.0.2.77" && o.Attribute == observation.AttrDeviceClass && o.Value == deviceclass.Decoy)
	}
	if !decoy {
		t.Error("the honeypot was not shown as a decoy")
	}
}

// A controller that cannot be read never calls the sync, so the stored
// exclusions stay; the prober is still released.
func TestUnreadableControllerKeepsTheLastKnownSet(t *testing.T) {
	status := http.StatusInternalServerError
	srv := controllerServer(t, &status)
	defer srv.Close()
	p, err := NewPoller(Config{BaseURL: srv.URL, Auth: Auth{APIKey: "test"}}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	rs := &recordingSync{}
	p.SetHoneypotSync(rs)
	if err := p.pollOnce(context.Background(), observation.NewSink("unifi", &countingAppender{sync: rs})); err == nil {
		t.Error("a failed honeypot read was not reported")
	}
	if len(rs.calls) != 0 {
		t.Errorf("the sync ran on a failed read and could have lifted exclusions: %+v", rs.calls)
	}
	select {
	case <-p.FirstPoll():
	default:
		t.Error("a failed first poll left the prober waiting")
	}
}

// Odd field types in other sections, or in a field Tessera does not need,
// do not cost the honeypot read.
func TestOddSectionsDoNotSpoilTheRead(t *testing.T) {
	body := `{"meta":{"rc":"ok"},"data":[
	  {"key":"mgmt","enabled":"yes","decoys":"none","honeypot":{"a":1}},
	  {"key":42},
	  "not an object",
	  {"key":"ips","honeypot_enabled":"on","honeypot":[{"ip_address":"192.0.2.81"}]},
	  {"key":"device_guard","enabled":1,"network_ids":"x","decoys":[{"ip_address":"192.0.2.82","state":7}]}]}`
	sections, err := decodeSettingSections([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	hps, found := parseHoneypots(sections)
	if !found || len(hps) != 2 {
		t.Fatalf("found=%v hps=%+v, want both honeypots", found, hps)
	}
	for _, h := range hps {
		if !h.Enabled {
			t.Errorf("%s: an unreadable enabled flag must read as on (shown), got off", h.Addr)
		}
	}
}

// Only a well-formed array answers. Every other shape of a present list, and
// a list with any element that cannot be read, is no answer, so the held
// exclusions stay; a missing or null list is no answer too; an explicit []
// is the one way to say "none".
func TestHoneypotListShapes(t *testing.T) {
	const ok, none, unanswered = "answer", "empty answer", "no answer"
	cases := map[string]struct{ body, want string }{
		"object":                    {`{"data":[{"key":"device_guard","enabled":true,"decoys":{"ip_address":"192.0.2.9"}}]}`, unanswered},
		"ips object":                {`{"data":[{"key":"ips","honeypot":{"ip_address":"192.0.2.9"}}]}`, unanswered},
		"string":                    {`{"data":[{"key":"device_guard","decoys":"192.0.2.9"}]}`, unanswered},
		"number":                    {`{"data":[{"key":"ips","honeypot":7}]}`, unanswered},
		"bool":                      {`{"data":[{"key":"device_guard","decoys":true}]}`, unanswered},
		"array of garbage":          {`{"data":[{"key":"device_guard","decoys":["junk",3,null]}]}`, unanswered},
		"mixed":                     {`{"data":[{"key":"device_guard","decoys":[{"ip_address":"192.0.2.9"},"junk"]}]}`, unanswered},
		"bad address":               {`{"data":[{"key":"device_guard","decoys":[{"ip_address":"192.0.2.9"},{"ip_address":"not-an-address"}]}]}`, unanswered},
		"cidr":                      {`{"data":[{"key":"device_guard","decoys":[{"ip_address":"192.0.2.9/32"}]}]}`, unanswered},
		"address a number":          {`{"data":[{"key":"device_guard","decoys":[{"ip_address":3221225993}]}]}`, unanswered},
		"address missing":           {`{"data":[{"key":"device_guard","decoys":[{"network_id":"net-a"}]}]}`, unanswered},
		"address null":              {`{"data":[{"key":"device_guard","decoys":[{"ip_address":null}]}]}`, unanswered},
		"old shape bad address":     {`{"data":[{"key":"ips","honeypot":[{"ip_address":"192.0.2.9"},{"ip_address":""}]}]}`, unanswered},
		"network_id a number":       {`{"data":[{"key":"device_guard","decoys":[{"ip_address":"192.0.2.9","network_id":5}]}]}`, ok},
		"version a number":          {`{"data":[{"key":"device_guard","decoys":[{"ip_address":"192.0.2.9","version":4}]}]}`, ok},
		"version an object":         {`{"data":[{"key":"ips","honeypot":[{"ip_address":"192.0.2.9","version":{"v":"v4"}}]}]}`, ok},
		"extra unknown fields":      {`{"data":[{"key":"device_guard","decoys":[{"ip_address":"192.0.2.9","mode":[1,2],"label":{"x":true},"port":null}]}]}`, ok},
		"null":                      {`{"data":[{"key":"device_guard","decoys":null}]}`, unanswered},
		"missing":                   {`{"data":[{"key":"device_guard","enabled":true}]}`, unanswered},
		"one bad, one good section": {`{"data":[{"key":"ips","honeypot":{"x":1}},{"key":"device_guard","decoys":[]}]}`, unanswered},
		"explicit []":               {`{"data":[{"key":"device_guard","enabled":true,"decoys":[]}]}`, none},
		"well formed":               {`{"data":[{"key":"device_guard","decoys":[{"ip_address":" 192.0.2.9 ","network_id":null}]}]}`, ok},
	}
	for name, c := range cases {
		sections, err := decodeSettingSections([]byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		hps, found := parseHoneypots(sections)
		got := unanswered
		switch {
		case found && len(hps) == 0:
			got = none
		case found:
			got = ok
		}
		if got != c.want {
			t.Errorf("%s: %s (%d honeypots), want %s", name, got, len(hps), c.want)
		}
	}
}

// At the poll: a malformed list never reaches the sync, so nothing is lifted.
func TestMalformedListKeepsTheHeldExclusions(t *testing.T) {
	status := http.StatusOK
	srv := controllerServerWith(t, &status, `{"meta":{"rc":"ok"},"data":[{"key":"device_guard","enabled":true,"decoys":{"ip_address":"192.0.2.9"}}]}`)
	defer srv.Close()
	p, err := NewPoller(Config{BaseURL: srv.URL, Auth: Auth{APIKey: "test"}}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	rs := &recordingSync{}
	p.SetHoneypotSync(rs)
	_ = p.pollOnce(context.Background(), observation.NewSink("unifi", &countingAppender{sync: rs}))
	if len(rs.calls) != 0 {
		t.Errorf("a malformed list reached the sync and could lift exclusions: %+v", rs.calls)
	}
}

// A poll that cannot read the honeypot list says so in the collector's
// status, from the first such poll, and the warning clears when a readable
// list comes back. The poll itself still reports its devices as read.
func TestUnreadableHoneypotListIsShown(t *testing.T) {
	var mu sync.Mutex
	body := `{"meta":{"rc":"ok"},"data":[{"key":"device_guard","enabled":true,"decoys":"192.0.2.9"}]}`
	mux := http.NewServeMux()
	mux.HandleFunc("/api/s/default/rest/setting", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write([]byte(body))
	})
	empty := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`)) }
	mux.HandleFunc("/api/s/default/stat/sta", empty)
	mux.HandleFunc("/api/s/default/stat/device", empty)
	mux.HandleFunc("/api/s/default/rest/networkconf", empty)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "warn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	rs := &recordingSync{}
	var p *Poller
	start := func() {
		t.Helper()
		var err error
		if p, err = NewPoller(Config{BaseURL: srv.URL, Auth: Auth{APIKey: "test"}}, time.Hour, nil); err != nil {
			t.Fatal(err)
		}
		p.SetHoneypotSync(rs)
		p.PersistWarnings(db)
	}
	poll := func() {
		t.Helper()
		if err := p.pollOnce(context.Background(), observation.NewSink("unifi", &countingAppender{sync: rs})); err != nil {
			t.Fatal(err)
		}
	}
	start()
	poll()
	st := p.Status()
	if st.State != "ok" || st.Warning == nil || st.Warning.ID != collector.WarnHoneypotUnread || st.Warning.Detail == "" {
		t.Fatalf("after an unreadable list: %+v (warning %+v)", st, st.Warning)
	}
	since := st.Warning.Since
	poll()
	if w := p.Status().Warning; w == nil || !w.Since.Equal(since) {
		t.Errorf("a second unreadable poll moved the start: %+v", w)
	}
	// A restart, as after a settings change: a new poller on the same
	// database keeps the start.
	time.Sleep(5 * time.Millisecond)
	start()
	poll()
	if w := p.Status().Warning; w == nil || !w.Since.Equal(since) {
		t.Errorf("a restart moved the start to %+v, want %v", w, since)
	}
	mu.Lock()
	body = settingsDeviceGuardJSON
	mu.Unlock()
	poll()
	if w := p.Status().Warning; w != nil {
		t.Errorf("a readable list did not clear the warning: %+v", w)
	}
	if v, _, _ := db.SettingGet(context.Background(), "collector_warning:unifi"); v != "" {
		t.Errorf("the stored start outlived the warning: %q", v)
	}
	if len(rs.calls) != 1 {
		t.Errorf("sync calls = %d, want 1 (only the readable list)", len(rs.calls))
	}
}

// A zoned decoy address is read without its zone, and the same address with
// and without one is listed once.
func TestParseHoneypotsDropsTheZone(t *testing.T) {
	body := `{"meta":{"rc":"ok"},"data":[{"key":"device_guard","enabled":true,
	  "decoys":[{"ip_address":"fe80::5%eth0","network_id":"net-iot"},{"ip_address":"fe80::5","network_id":"net-iot"}]}]}`
	sections, err := decodeSettingSections([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	hps, found := parseHoneypots(sections)
	if !found || len(hps) != 1 || hps[0].Addr != netip.MustParseAddr("fe80::5") {
		t.Fatalf("got %+v (found %v), want one fe80::5 without a zone", hps, found)
	}
}
