package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// writeDuringHide is a store that, once armed, writes rows to the log in the
// middle of a viewer's read: after the read has started working out what to
// hide, before it reads the log. It stands in for a collector writing at
// that moment.
type writeDuringHide struct {
	store.Store
	mu    sync.Mutex
	write func()
}

func (w *writeDuringHide) RecentAddresses(ctx context.Context, since time.Time) ([]store.AddressSighting, error) {
	out, err := w.Store.RecentAddresses(ctx, since)
	w.mu.Lock()
	f := w.write
	w.write = nil
	w.mu.Unlock()
	if f != nil {
		f()
	}
	return out, err
}

// A hidden device's first rows at a new address, written while a viewer's
// read of the log is working out what to hide, are not shown in that read
// (2.1.1 item 1). The read holds itself to the rows it had seen when it
// started; the next read shows them hidden.
func TestObservationsReadHoldsToTheRowsItsHiddenSetSaw(t *testing.T) {
	ws := &writeDuringHide{}
	h := newExclusionHarness(t, func(o *Options) {
		ws.Store = o.Store
		o.Store = ws
		o.Exclusions = exclusion.New(ws, nil)
	})
	ctx := context.Background()
	const hiddenMAC, newIP = "02:00:00:00:21:01", "203.0.113.120"
	if code, _ := h.create(h.operator, map[string]any{"target": hiddenMAC, "reach": "hidden", "reason": "lab"}); code != http.StatusCreated {
		t.Fatalf("create → %d", code)
	}
	sink := observation.NewSink("sensor", h.st)
	ws.mu.Lock()
	ws.write = func() {
		now := time.Now()
		// The address row first, then its binding: a collector that sees
		// the address before it learns the MAC behind it.
		if _, err := sink.Record(ctx, observation.SourceActiveICMP, observation.SubjectIPv4, newIP, observation.AttrLiveness, "up", 90, observation.At(now)); err != nil {
			t.Error(err)
		}
		if _, err := sink.Record(ctx, observation.SourcePassiveARP, observation.SubjectMAC, hiddenMAC, observation.AttrIPBinding, newIP, 90, observation.At(now)); err != nil {
			t.Error(err)
		}
	}
	ws.mu.Unlock()

	for i, want := range []string{"the read that raced the write", "the next read"} {
		code, body := h.do(h.viewer, "GET", "/api/observations?limit=500", nil)
		if code != http.StatusOK {
			t.Fatalf("read %d → %d", i, code)
		}
		if strings.Contains(body, newIP) || strings.Contains(body, hiddenMAC) {
			t.Errorf("%s shows the hidden device's new address: %s", want, body)
		}
	}
	// An operator asking for hidden devices sees the rows: they were written.
	if _, body := h.do(h.operator, "GET", "/api/observations?limit=500&include_hidden=1", nil); !strings.Contains(body, newIP) {
		t.Errorf("operator with include_hidden lost the rows: %s", body)
	}
}

type noDNS struct{}

func (noDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("no DNS in tests")
}

// A new device seen with a host name a hidden FQDN exclusion names is hidden
// from a viewer before the next reconcile, and so are the addresses it owns
// (2.1.1 item 2). The name is matched as ParseTarget stores a target: case
// and a trailing dot do not matter. A device the entity layer already has is
// left to the exclusion's resolved addresses, a bare first label does not
// match, and a name-matched device does not take a visible device's address.
func TestHiddenHostNameHidesANewDeviceBeforeTheNextReconcile(t *testing.T) {
	h := newExclusionHarness(t, func(o *Options) {
		reg := exclusion.New(o.Store, nil)
		reg.SetResolver(noDNS{})
		o.Exclusions = reg
	})
	ctx := context.Background()
	const (
		target            = "cam.example.com"
		newMAC, newIP     = "02:00:00:00:21:10", "203.0.113.130"
		mdnsIP            = "203.0.113.131"
		shortMAC, shortIP = "02:00:00:00:21:11", "203.0.113.132"
	)
	if code, _ := h.create(h.operator, map[string]any{"target": target, "reach": "hidden", "reason": "lab"}); code != http.StatusCreated {
		t.Fatalf("create → %d", code)
	}
	sink := observation.NewSink("dhcp", h.st)
	rec := func(src observation.Source, st observation.SubjectType, subject string, attr observation.Attribute, value string) {
		t.Helper()
		if _, err := sink.Record(ctx, src, st, subject, attr, value, 90, observation.At(time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceDHCPLeases, observation.SubjectMAC, newMAC, observation.AttrHostname, "CAM.Example.com.")
	rec(observation.SourceDHCPLeases, observation.SubjectMAC, newMAC, observation.AttrIPBinding, newIP)
	rec(observation.SourceActiveICMP, observation.SubjectIPv4, newIP, observation.AttrLiveness, "up")
	// An mDNS binding is not ownership: a sleep proxy answers for others.
	rec(observation.SourcePassiveMDNS, observation.SubjectMAC, newMAC, observation.AttrIPBinding, mdnsIP)
	rec(observation.SourceActiveICMP, observation.SubjectIPv4, mdnsIP, observation.AttrLiveness, "up")
	// It also claims a visible device's address by ARP: a name anyone can
	// announce does not take that address from the device the entity layer
	// says holds it.
	rec(observation.SourcePassiveARP, observation.SubjectMAC, newMAC, observation.AttrIPBinding, exIPa)
	// Only the first label: not the exclusion's name.
	rec(observation.SourceDHCPLeases, observation.SubjectMAC, shortMAC, observation.AttrHostname, "cam")
	rec(observation.SourceDHCPLeases, observation.SubjectMAC, shortMAC, observation.AttrIPBinding, shortIP)
	// A device the entity layer has (the harness reconciled it) that reports
	// the name now is not hidden from the log alone.
	rec(observation.SourceDHCPLeases, observation.SubjectMAC, exMACa, observation.AttrHostname, target)

	code, body := h.do(h.viewer, "GET", "/api/observations?limit=500", nil)
	if code != http.StatusOK {
		t.Fatalf("viewer observations → %d", code)
	}
	for _, v := range []string{newMAC, newIP} {
		if strings.Contains(body, v) {
			t.Errorf("viewer sees %s of the device at the hidden name: %s", v, body)
		}
	}
	for _, v := range []string{mdnsIP, shortMAC, shortIP, exMACa, exIPa} {
		if !strings.Contains(body, v) {
			t.Errorf("viewer lost %s, which the hidden name does not cover: %s", v, body)
		}
	}
	if _, body := h.do(h.operator, "GET", "/api/observations?limit=500&include_hidden=1", nil); !strings.Contains(body, newMAC) {
		t.Errorf("operator with include_hidden lost the device: %s", body)
	}
}

// Event text of a visible device that names a hidden address or a hidden
// MAC has them replaced for a viewer, alike in the change history, the
// summary and its pages (2.1.1 item 4). Words are left alone, even when a
// hidden device has reported one of them as its host name (QA's sequence:
// a hidden MAC calling itself "offline", "nas" and "printer" must not turn
// "Offline: gw-lab" or "server → nas" into "[hidden]"). Operators and
// admins read the text as recorded.
func TestEventTextRedactsHiddenAddressesForViewers(t *testing.T) {
	h := newExclusionHarness(t, func(o *Options) { o.Exclusions = exclusion.New(o.Store, nil) })
	ctx := context.Background()
	const (
		hiddenIP, hiddenMAC          = "192.0.2.90", "02:00:00:00:21:20"
		shownMAC, shownIP, shownName = "02:00:00:00:21:21", "203.0.113.140", "gw-lab"
	)
	for _, target := range []string{hiddenIP, hiddenMAC} {
		if code, _ := h.create(h.operator, map[string]any{"target": target, "reach": "hidden", "reason": "lab"}); code != http.StatusCreated {
			t.Fatalf("create %s → %d", target, code)
		}
	}
	sink := observation.NewSink("dhcp", h.st)
	for _, n := range []string{"offline", "nas", "printer"} {
		if _, err := sink.Record(ctx, observation.SourceDHCPLeases, observation.SubjectMAC, hiddenMAC,
			observation.AttrHostname, n, 90, observation.At(time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.st.AppendEvents(ctx, []entity.Event{
		{Kind: entity.EventNewDevice, StableID: "mac:" + shownMAC, Message: "🆕 New device: " + shownName + " (" + hiddenIP + ")"},
		{Kind: entity.EventOffline, StableID: "mac:" + shownMAC, Message: "🔴 Offline: " + shownName + " (" + hiddenIP + ")", Old: "online", New: "offline"},
		{Kind: entity.EventIPChanged, StableID: "mac:" + shownMAC, Message: "🔀 " + shownName + ": IP changed " + hiddenIP + " → " + shownIP, Old: hiddenIP, New: shownIP},
		{Kind: entity.EventKindChanged, StableID: "mac:" + shownMAC, Message: shownName + ": kind changed from server to nas", Old: "server", New: "nas"},
		{Kind: entity.EventNameChanged, StableID: "mac:" + shownMAC, Message: shownName + ": printer seen beside " + hiddenMAC + ".", Old: "printer", New: shownName},
	}); err != nil {
		t.Fatal(err)
	}
	paths := []string{"/api/events", "/api/events/summary?since=7d", "/api/events/summary?since=7d&group=moved", "/api/events/summary?since=7d&group=changed"}
	for _, path := range paths {
		code, body := h.do(h.viewer, "GET", path, nil)
		if code != http.StatusOK {
			t.Fatalf("viewer %s → %d", path, code)
		}
		for _, v := range []string{hiddenIP, hiddenMAC} {
			if strings.Contains(body, v) {
				t.Errorf("viewer %s names hidden %s: %s", path, v, body)
			}
		}
		for _, v := range []string{shownName, redactedToken} {
			if !strings.Contains(body, v) {
				t.Errorf("viewer %s lost %s: %s", path, v, body)
			}
		}
		if _, body := h.do(h.operator, "GET", path, nil); !strings.Contains(body, hiddenMAC) && !strings.Contains(body, hiddenIP) || strings.Contains(body, redactedToken) {
			t.Errorf("operator %s lost the recorded text: %s", path, body)
		}
	}
	_, body := h.do(h.viewer, "GET", "/api/events", nil)
	for _, v := range []string{"Offline: " + shownName, "kind changed from server to nas", `"new":"nas"`, `"new":"offline"`, `"old":"printer"`, shownName + ": printer seen", shownIP} {
		if !strings.Contains(body, v) {
			t.Errorf("viewer events lost %q: a word was redacted: %s", v, body)
		}
	}
}

func TestEventRedactorTokens(t *testing.T) {
	er := eventRedactor{hidden: map[string]bool{"192.0.2.9": true, "2001:db8::9": true, "02:00:00:00:21:30": true}}
	for in, want := range map[string]string{
		"Offline: x (192.0.2.9)":                          "Offline: x ([hidden])",
		"moved 192.0.2.9 → 192.0.2.90":                    "moved [hidden] → 192.0.2.90",
		"at 2001:DB8::9.":                                 "at [hidden].",
		"MAC 02:00:00:00:21:30: seen":                     "MAC [hidden]: seen",
		"port 192.0.2.9:443 open":                         "port [hidden] open",
		"v6 [2001:db8::9]:22 and ::ffff:192.0.2.9":        "v6 [hidden] and [hidden]",
		"dashed 02-00-00-00-21-30, dotted 0200.0000.2130": "dashed [hidden], dotted [hidden]",
		"key ip:192.0.2.9 and mac:02:00:00:00:21:30":      "key [hidden] and [hidden]",
		"offline nas printer 192.0.2.91 is fine":          "offline nas printer 192.0.2.91 is fine",
	} {
		if got := er.text(in); got != want {
			t.Errorf("text(%q) = %q, want %q", in, got, want)
		}
	}
	if got := (eventRedactor{}).text("192.0.2.9"); got != "192.0.2.9" {
		t.Errorf("zero redactor changed text: %q", got)
	}
}
