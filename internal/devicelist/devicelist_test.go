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

// A synthetic list in the shape the parser reads. The product names and
// codes are invented; nothing here comes from Ubiquiti's list.
const fixture = `{"version":"example","devices":[
  {"id":"a","shortnames":["EXAP1","EX-AP-1"],"sysids":["0xa001"],
   "product":{"name":"Example Access Point One","abbrev":"EX-AP-1"},
   "unifi":{"network":{"numberOfPorts":1}}},
  {"id":"b","shortnames":["EXSW8"],"sysids":[40962],
   "product":{"name":"Example Switch 8","abbrev":"EX-SW-8"},
   "unifi":{"network":{"numberOfPorts":8,"radios":{}}}},
  {"id":"c","shortnames":["EXGW"],"product":{"abbrev":"EX-GW"}},
  {"id":"d","shortnames":["NONAME"],"product":{}},
  {"id":"e","shortnames":"not-a-list"}
]}`

func TestParseFixture(t *testing.T) {
	l, err := Parse(strings.NewReader(fixture), MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		model, short string
		sysid        int
		want         string
		ports        int
	}{
		{"EXAP1", "", 0, "Example Access Point One", 1},
		{"ex-ap-1", "", 0, "Example Access Point One", 1}, // case and punctuation
		{"UNKNOWN", "EXSW8", 0, "Example Switch 8", 8},    // shortname
		{"UNKNOWN", "", 0xa002, "Example Switch 8", 8},    // numeric sysid
		{"UNKNOWN", "", 0xa001, "Example Access Point One", 1},
		{"EXGW", "", 0, "EX-GW", 0}, // abbreviation when there is no name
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
	if _, ok := l.Ports("EX-GW"); ok {
		t.Error("a product without a port count reported one")
	}
	var nilList *List
	if _, ok := nilList.Lookup("EXAP1", "", 0); ok {
		t.Error("a nil list found something")
	}
}

func TestParseRejects(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":         `{"devices":[`,
		"wrong shape":      `["devices"]`,
		"no devices":       `{"version":"x"}`,
		"no usable entry":  `{"devices":[{"product":{"name":"Nameless code"}}]}`,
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
	now := time.Now()
	s.Now = func() time.Time { return now }

	if fetched, err := s.Refresh(context.Background()); err != nil || !fetched {
		t.Fatalf("first refresh: fetched=%v err=%v", fetched, err)
	}
	if Active().Len() != 3 {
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
		if Active().Len() != 3 {
			t.Errorf("%s: the list in use was dropped", name)
		}
		if raw, _ := os.ReadFile(s.Path); string(raw) != fixture {
			t.Errorf("%s: the cached copy changed", name)
		}
	}

	// A new process starts from the cached copy without a download.
	Use(nil)
	if err := s.LoadCached(); err != nil || Active().Len() != 3 {
		t.Fatalf("LoadCached: %v, %d codes", err, Active().Len())
	}
	status, body = http.StatusOK, strings.Replace(fixture, "Example Switch 8", "Example Switch Eight", 1)
	s.Max = 0
	if fetched, err := s.Refresh(context.Background()); err != nil || !fetched {
		t.Fatalf("stale refresh: fetched=%v err=%v", fetched, err)
	}
	if e, _ := Active().Lookup("EXSW8", "", 0); e.Name != "Example Switch Eight" {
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
