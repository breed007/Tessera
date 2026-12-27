package devicelist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A synthetic list in the shape of Ubiquiti's (see the package comment). The
// products, codes and ids are invented; nothing here comes from the real list.
const fixture = `{"devices":[
  {"id":"a","sku":"EX-AP-1-US","shortnames":["EXAP1"],"sysid":"0xa001","sysids":["0xa001"],
   "product":{"name":"Example Access Point One","abbrev":"EX-AP-1"},"line":{"id":"unifi","name":"UniFi"},
   "deviceType":"accessPoint","icon":{"id":"x"},"triplets":[{"k":"v"}],"uisp":{"x":1},
   "unifi":{"adoptability":"adoptable","network":{"model":"ZXAP1","type":"uap","numberOfPorts":1,
     "chipset":"example","deviceCapabilities":["x"],"features":{},"radios":{}}}},
  {"id":"b","sku":"EX-SW-8","shortnames":["EXSW8"],"sysid":40962,
   "product":{"name":"Example Switch 8","abbrev":"EX-SW-8"},
   "unifi":{"network":{"model":"ZXSW8","type":"usw","numberOfPorts":8,"ports":{"standard":8}}}},
  {"id":"c","sku":"EX-SW-24","shortnames":["EXSW24"],"product":{"name":"Example Switch 24"},
   "unifi":{"network":{"model":"ZXSW24","type":"usw"}}},
  {"id":"d","sku":"EX-CAM","product":{"name":"Example Camera"}},
  {"id":"e","shortnames":["NONAME"],"product":{}},
  {"id":"f","shortnames":"not-a-list","product":{"name":7}}
]}`

func TestParseFixture(t *testing.T) {
	l, err := Parse(strings.NewReader(fixture), MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 4 {
		t.Errorf("products = %d, want 4", l.Len())
	}
	cases := []struct {
		model, short string
		sysid        int
		want         string
		ports        int
	}{
		{"ZXAP1", "", 0, "Example Access Point One", 1},        // unifi.network.model
		{"zx-ap-1", "", 0, "Example Access Point One", 1},      // case and punctuation
		{"UNKNOWN", "EXAP1", 0, "Example Access Point One", 1}, // shortname
		{"EX-SW-8", "", 0, "Example Switch 8", 8},              // sku
		{"UNKNOWN", "", 0xa002, "Example Switch 8", 8},         // numeric sysid
		{"UNKNOWN", "", 0xa001, "Example Access Point One", 1}, // hex sysid
		{"ZXSW24", "", 0, "Example Switch 24", 0},              // no port count
		{"EX-CAM", "", 0, "Example Camera", 0},                 // no unifi object
	}
	for _, c := range cases {
		e, ok := l.Lookup(c.model, c.short, c.sysid)
		if !ok || e.Name != c.want || e.Ports != c.ports {
			t.Errorf("Lookup(%q,%q,%#x) = %+v,%v; want %q with %d ports", c.model, c.short, c.sysid, e, ok, c.want, c.ports)
		}
	}
	if _, ok := l.Lookup("NONAME", "", 0); ok {
		t.Error("a product with no name was indexed")
	}
	if n, ok := l.Ports("Example Switch 8"); !ok || n != 8 {
		t.Errorf("Ports by name = %d,%v", n, ok)
	}
	if n, ok := l.Ports("EX-SW-8"); !ok || n != 8 {
		t.Errorf("Ports by abbreviation = %d,%v", n, ok)
	}
	if _, ok := l.Ports("Example Switch 24"); ok {
		t.Error("a product without a port count reported one")
	}
	var nilList *List
	if _, ok := nilList.Lookup("ZXAP1", "", 0); ok {
		t.Error("a nil list found something")
	}
}

func TestParseRejects(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":         `{"devices":[`,
		"wrong shape":      `["devices"]`,
		"no devices":       `{"version":"x"}`,
		"no usable entry":  `{"devices":[{"product":{"name":"Codeless"}},{"sku":"X"}]}`,
		"devices not list": `{"devices":{"a":1}}`,
	} {
		if _, err := Parse(strings.NewReader(body), MaxBytes); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse(strings.NewReader(fixture), int64(len(fixture)-1)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("an oversized document: %v", err)
	}
}

// listServer serves body, counting requests.
func listServer(t *testing.T, status *int, body *string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("the source sent a %s", r.Method)
		}
		w.WriteHeader(*status)
		_, _ = w.Write([]byte(*body))
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func testSource(t *testing.T, url string) *Source {
	t.Helper()
	t.Cleanup(func() { Use(nil) })
	Use(nil)
	return &Source{URL: url, Path: filepath.Join(t.TempDir(), FileName), Client: &http.Client{Timeout: 5 * time.Second}}
}

// A good download is saved and used; a fresh copy is not fetched again; a
// stale one is; a failed, oversized or malformed refresh keeps the last good
// copy on disk and in use.
func TestRefreshKeepsTheLastGoodCopy(t *testing.T) {
	status, body := http.StatusOK, fixture
	srv, hits := listServer(t, &status, &body)
	s := testSource(t, srv.URL)
	now := time.Now().Add(time.Minute) // just after the copy is written
	s.Now = func() time.Time { return now }

	if fetched, err := s.Refresh(context.Background()); err != nil || !fetched {
		t.Fatalf("first refresh: fetched=%v err=%v", fetched, err)
	}
	if Active().Len() != 4 {
		t.Fatalf("list in use has %d codes", Active().Len())
	}
	if fi, err := os.Stat(s.Path); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("cached copy: %v %v", fi, err)
	}
	if fetched, _ := s.Refresh(context.Background()); fetched || hits.Load() != 1 {
		t.Errorf("a fresh copy was fetched again (requests: %d)", hits.Load())
	}

	now = now.Add(MaxAge + time.Hour) // stale from here on
	for name, set := range map[string]func(){
		"HTTP error": func() { status, body = http.StatusBadGateway, "" },
		"bad JSON":   func() { status, body = http.StatusOK, `{"devices":[` },
		"not a list": func() { status, body = http.StatusOK, `{"devices":[]}` },
		"too large":  func() { status, body = http.StatusOK, fixture+strings.Repeat(" ", 64) },
	} {
		set()
		s.Max = int64(len(fixture)) + 8
		if _, err := s.Refresh(context.Background()); err == nil {
			t.Errorf("%s: refresh succeeded", name)
		}
		if Active().Len() != 4 {
			t.Errorf("%s: the list in use was dropped", name)
		}
		if raw, _ := os.ReadFile(s.Path); string(raw) != fixture {
			t.Errorf("%s: the cached copy changed", name)
		}
	}

	// A new process starts from the cached copy without a download.
	Use(nil)
	if err := s.LoadCached(); err != nil || Active().Len() != 4 {
		t.Fatalf("LoadCached: %v, %d codes", err, Active().Len())
	}
	status, body = http.StatusOK, strings.Replace(fixture, "Example Switch 8", "Example Switch Eight", 1)
	s.Max = 0
	if fetched, err := s.Refresh(context.Background()); err != nil || !fetched {
		t.Fatalf("stale refresh: fetched=%v err=%v", fetched, err)
	}
	if e, _ := Active().Lookup("ZXSW8", "", 0); e.Name != "Example Switch Eight" {
		t.Errorf("the refreshed list was not put in use: %+v", e)
	}
}

// No cached copy, no list: nothing is in use and nothing fails.
func TestNoCopyIsNoList(t *testing.T) {
	s := testSource(t, "http://192.0.2.1/unused")
	if err := s.LoadCached(); err != nil {
		t.Fatal(err)
	}
	if Active() != nil {
		t.Error("a list is in use with no copy")
	}
	if err := os.WriteFile(s.Path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadCached(); err == nil || Active() != nil {
		t.Errorf("a damaged copy: err=%v, in use=%v", err, Active() != nil)
	}
}

// Errors from a failed download never carry the address, its credentials or
// its query.
func TestErrorsDoNotQuoteTheURL(t *testing.T) {
	status, body := http.StatusOK, fixture
	srv, _ := listServer(t, &status, &body)
	srv.Close() // connection refused
	secretURL := strings.Replace(srv.URL, "http://", "http://user:hunter2@", 1) + "/list.json?token=hunter3"
	s := testSource(t, secretURL)
	_, err := s.Refresh(context.Background())
	if err == nil {
		t.Fatal("a refused download succeeded")
	}
	for _, leak := range []string{"hunter2", "hunter3", "user:", strings.TrimPrefix(srv.URL, "http://")} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error quotes %q: %v", leak, err)
		}
	}
}

// Turning the download off removes the copy and the list in use.
func TestDisableRemovesTheCopy(t *testing.T) {
	status, body := http.StatusOK, fixture
	srv, _ := listServer(t, &status, &body)
	s := testSource(t, srv.URL)
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := Disable(filepath.Dir(s.Path)); err != nil {
		t.Fatal(err)
	}
	if Active() != nil {
		t.Error("a list is still in use")
	}
	if _, err := os.Stat(s.Path); !os.IsNotExist(err) {
		t.Errorf("the cached copy is still there: %v", err)
	}
	if err := Disable(filepath.Dir(s.Path)); err != nil {
		t.Errorf("disabling twice: %v", err)
	}
}

// The production source points at Ubiquiti, and only NewSource builds it:
// every test above serves its own list.
func TestNewSourceUsesTheDataDirectory(t *testing.T) {
	s := NewSource("/var/lib/tessera", nil)
	if s.URL != URL || s.Path != filepath.Join("/var/lib/tessera", FileName) {
		t.Errorf("%+v", s)
	}
}

// A redirect is followed only to the same scheme and host.
func TestRedirectsStayOnTheHost(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/list.json", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(fixture))
	}))
	t.Cleanup(good.Close)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(fixture)) }))
	t.Cleanup(other.Close)
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Same address, other port: another host as far as a URL goes.
		http.Redirect(w, r, other.URL+"/list.json", http.StatusFound)
	}))
	t.Cleanup(away.Close)

	s := testSource(t, good.URL+"/moved")
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Errorf("a same-host redirect was refused: %v", err)
	}
	s = testSource(t, away.URL+"/list.json")
	_, err := s.Refresh(context.Background())
	if err == nil || Active() != nil {
		t.Errorf("a redirect to another host was followed: %v", err)
	} else if strings.Count(err.Error(), "devicelist:") != 1 {
		t.Errorf("error repeats its prefix: %v", err)
	}
}

// A cached copy dated in the future is stale, not fresh for ever.
func TestFutureCopyIsStale(t *testing.T) {
	status, body := http.StatusOK, fixture
	srv, hits := listServer(t, &status, &body)
	s := testSource(t, srv.URL)
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(30 * 24 * time.Hour)
	if err := os.Chtimes(s.Path, future, future); err != nil {
		t.Fatal(err)
	}
	if fetched, err := s.Refresh(context.Background()); err != nil || !fetched || hits.Load() != 2 {
		t.Errorf("a future-dated copy was trusted: fetched=%v err=%v requests=%d", fetched, err, hits.Load())
	}
}

// The production dialer reaches public addresses only.
func TestPublicOnly(t *testing.T) {
	for addr, ok := range map[string]bool{
		"93.184.216.34:443":    true,
		"[2606:4700::1]:443":   true,
		"192.0.2.10:443":       false, // documentation
		"203.0.113.5:443":      false,
		"127.0.0.1:443":        false,
		"10.1.2.3:443":         false,
		"192.168.1.1:443":      false,
		"172.16.0.1:443":       false,
		"169.254.169.254:80":   false,
		"0.0.0.0:443":          false,
		"0.1.2.3:443":          false,
		"100.64.0.1:443":       false,
		"198.18.0.1:443":       false,
		"192.0.0.8:443":        false,
		"240.0.0.1:443":        false,
		"255.255.255.255:443":  false,
		"224.0.0.1:443":        false,
		"[::1]:443":            false,
		"[fe80::1%en0]:443":    false,
		"[fd00::1]:443":        false,
		"[::ffff:10.0.0.1]:80": false,
		"[64:ff9b::a00:1]:443": false,
		"[2002:a00:1::1]:443":  false,
		"[2001:db8::1]:443":    false,
		"[fec0::1]:443":        false,
		"[feff::1]:443":        false,
		"[::1.2.3.4]:443":      false,
		"[::203.0.113.9]:443":  false,
		"[::]:443":             false,
	} {
		if err := publicOnly("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("%s: err=%v, want allowed=%v", addr, err, ok)
		}
	}
	if NewSource(t.TempDir(), nil).Client == nil {
		t.Error("the production source has no guarded client")
	}
}

// Where numberOfPorts is missing, unifi.network.ports gives the count, as on
// a patch panel; a ports value in another shape is tolerated and counts
// nothing, and numberOfPorts wins when both are there.
func TestPortsObjectFillsTheCount(t *testing.T) {
	const doc = `{"devices":[
	  {"sku":"EX-PP-24","product":{"name":"Example Patch Panel 24"},"unifi":{"network":{"model":"ZXPP24","ports":{"standard":24}}}},
	  {"sku":"EX-PP-MIX","product":{"name":"Example Patch Panel Mixed"},"unifi":{"network":{"model":"ZXPPM","ports":{"standard":12,"sfp":[{"id":1},{"id":2}],"label":"rear","note":{"x":1}}}}},
	  {"sku":"EX-PP-ARR","product":{"name":"Example Patch Panel Array"},"unifi":{"network":{"model":"ZXPPA","ports":[1,2,3]}}},
	  {"sku":"EX-PP-STR","product":{"name":"Example Patch Panel String"},"unifi":{"network":{"model":"ZXPPS","ports":"24"}}},
	  {"sku":"EX-PP-NEG","product":{"name":"Example Patch Panel Negative"},"unifi":{"network":{"model":"ZXPPN","ports":{"standard":-4}}}},
	  {"sku":"EX-SW-BOTH","product":{"name":"Example Switch Both"},"unifi":{"network":{"model":"ZXSWB","numberOfPorts":10,"ports":{"standard":8}}}}
	]}`
	l, err := Parse(strings.NewReader(doc), MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	for model, want := range map[string]int{"ZXPP24": 24, "ZXPPM": 14, "ZXPPA": 0, "ZXPPS": 0, "ZXPPN": 0, "ZXSWB": 10} {
		e, ok := l.Lookup(model, "", 0)
		if !ok || e.Ports != want {
			t.Errorf("Lookup(%q) = %+v,%v; want %d ports", model, e, ok, want)
		}
	}
}
