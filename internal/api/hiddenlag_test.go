package api

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/observation"
)

// A hidden exclusion on an address with no device yet keeps that address
// from a viewer from the moment the controller declares a decoy there, not
// from the next reconcile (2.0.1 item 10, QA's sequence): the controller's
// no-probe exclusion, its change-history entry and the controller's
// observations all name the address before the entity layer has it.
func TestHiddenAddressIsHiddenBeforeTheNextReconcile(t *testing.T) {
	var reg *exclusion.Registry
	h := newExclusionHarness(t, func(o *Options) {
		reg = exclusion.New(o.Store, nil)
		o.Exclusions = reg
	})
	ctx := context.Background()
	// seenOnly is in the hidden range and only in the log: no exclusion
	// names it, so only the recent-address match can keep it out.
	const decoy, inRange, seenOnly, rng = "192.0.2.77", "198.51.100.9", "198.51.100.10", "198.51.100.0/24"
	for _, target := range []string{decoy, rng} {
		if code, _ := h.create(h.operator, map[string]any{"target": target, "reach": "hidden", "reason": "lab"}); code != http.StatusCreated {
			t.Fatalf("create %s → %d", target, code)
		}
	}
	// The controller sync: a no-probe exclusion on each decoy, then the
	// collector's decoy observations. No reconcile runs.
	if err := reg.SyncController(ctx, h.st, "unifi",
		[]exclusion.ControllerTarget{{Addr: netip.MustParseAddr(decoy), Reason: "honeypot"}, {Addr: netip.MustParseAddr(inRange), Reason: "honeypot"}}); err != nil {
		t.Fatal(err)
	}
	sink := observation.NewSink("unifi", h.st)
	for _, ip := range []string{decoy, inRange, seenOnly} {
		if _, err := sink.Record(ctx, observation.SourceUniFi, observation.SubjectIPv4, ip, observation.AttrDeviceClass, "decoy", 90, observation.At(time.Now())); err != nil {
			t.Fatal(err)
		}
	}

	for _, path := range []string{"/api/exclusions", "/api/events", "/api/events/summary", "/api/observations"} {
		code, body := h.do(h.viewer, "GET", path, nil)
		if code != http.StatusOK {
			t.Errorf("viewer %s → %d", path, code)
			continue
		}
		for _, ip := range []string{decoy, inRange, seenOnly} {
			if strings.Contains(body, ip) {
				t.Errorf("viewer %s names hidden %s before the reconcile: %s", path, ip, body)
			}
		}
	}
	// A device outside the hidden range is still shown.
	if _, err := sink.Record(ctx, observation.SourceUniFi, observation.SubjectIPv4, "198.51.101.5", observation.AttrDeviceClass, "camera", 90, observation.At(time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, body := h.do(h.viewer, "GET", "/api/observations", nil); !strings.Contains(body, "198.51.101.5") {
		t.Errorf("an address outside the hidden range was hidden: %s", body)
	}
	// The operator still sees the controller's exclusions.
	_, body := h.do(h.operator, "GET", "/api/exclusions", nil)
	if !strings.Contains(body, decoy) {
		t.Errorf("operator list lost the controller exclusion: %s", body)
	}
}

// A brand-new device at a hidden address, or in a hidden range, keeps its MAC
// and host name from a viewer before the next reconcile, and a hidden MAC
// keeps the address it was just bound to (the 2.0.1 known gap). Only the log
// has any of it: no reconcile runs.
func TestHiddenDeviceBindingsAreHiddenBeforeTheNextReconcile(t *testing.T) {
	h := newExclusionHarness(t, func(o *Options) { o.Exclusions = exclusion.New(o.Store, nil) })
	ctx := context.Background()
	const (
		hiddenIP, rng, inRange   = "192.0.2.79", "198.51.100.0/24", "198.51.100.33"
		hiddenMAC, macNewIP      = "02:00:00:00:20:50", "203.0.113.80"
		atIP, atRange            = "02:00:00:00:20:4f", "02:00:00:00:20:51"
		nameAtIP, nameAtRange    = "synthetic-ipleak", "synthetic-rangeleak"
		shownMAC, shownIP, shown = "02:00:00:00:20:52", "203.0.113.90", "synthetic-shown"
	)
	for _, target := range []string{hiddenIP, rng, hiddenMAC} {
		if code, _ := h.create(h.operator, map[string]any{"target": target, "reach": "hidden", "reason": "lab"}); code != http.StatusCreated {
			t.Fatalf("create %s → %d", target, code)
		}
	}
	sink := observation.NewSink("dhcp", h.st)
	rec := func(st observation.SubjectType, subject string, attr observation.Attribute, value string) {
		t.Helper()
		if _, err := sink.Record(ctx, observation.SourceDHCPLeases, st, subject, attr, value, 90, observation.At(time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SubjectMAC, atIP, observation.AttrIPBinding, hiddenIP)
	rec(observation.SubjectMAC, atIP, observation.AttrHostname, nameAtIP)
	rec(observation.SubjectMAC, atRange, observation.AttrIPBinding, inRange)
	rec(observation.SubjectMAC, atRange, observation.AttrHostname, nameAtRange)
	rec(observation.SubjectMAC, hiddenMAC, observation.AttrIPBinding, macNewIP)
	rec(observation.SubjectIPv4, macNewIP, observation.AttrDeviceClass, "camera")
	rec(observation.SubjectMAC, shownMAC, observation.AttrIPBinding, shownIP)
	rec(observation.SubjectMAC, shownMAC, observation.AttrHostname, shown)

	for _, path := range []string{"/api/observations?limit=500", "/api/events", "/api/events/summary"} {
		code, body := h.do(h.viewer, "GET", path, nil)
		if code != http.StatusOK {
			t.Errorf("viewer %s → %d", path, code)
			continue
		}
		for _, v := range []string{atIP, nameAtIP, atRange, nameAtRange, hiddenMAC, macNewIP} {
			if strings.Contains(body, v) {
				t.Errorf("viewer %s names %s before the reconcile: %s", path, v, body)
			}
		}
	}
	// A device on no hidden target is still shown.
	_, body := h.do(h.viewer, "GET", "/api/observations?limit=500", nil)
	for _, v := range []string{shownMAC, shownIP, shown} {
		if !strings.Contains(body, v) {
			t.Errorf("viewer lost %s, which nothing hides: %s", v, body)
		}
	}
}

// Hiding crosses a binding only when the binding means ownership. The
// gateway that answers ARP for a controller-declared honeypot at a hidden
// address is not hidden with it (it would be for as long as it answers), and
// a Bonjour sleep proxy's mDNS answers for other hosts neither hide those
// hosts when the proxy is hidden nor hide the proxy when a host is.
func TestHiddenBindingsFollowOwnershipOnly(t *testing.T) {
	var reg *exclusion.Registry
	h := newExclusionHarness(t, func(o *Options) {
		reg = exclusion.New(o.Store, nil)
		o.Exclusions = reg
	})
	ctx := context.Background()
	const (
		honeypot, gateway, gwName = "192.0.2.250", "00:00:5e:00:53:01", "synthetic-gateway"
		hiddenProxy, servedIP     = "02:00:00:00:20:60", "203.0.113.70"
		hiddenHost, shownProxy    = "192.0.2.71", "02:00:00:00:20:61"
	)
	if err := reg.SyncController(ctx, h.st, "unifi", []exclusion.ControllerTarget{{Addr: netip.MustParseAddr(honeypot), Reason: "honeypot"}}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{honeypot, hiddenProxy, hiddenHost} {
		if code, _ := h.create(h.operator, map[string]any{"target": target, "reach": "hidden", "reason": "lab"}); code != http.StatusCreated {
			t.Fatalf("create %s → %d", target, code)
		}
	}
	rec := func(src observation.Source, st observation.SubjectType, subject string, attr observation.Attribute, value string) {
		t.Helper()
		if _, err := observation.NewSink(string(src), h.st).Record(ctx, src, st, subject, attr, value, 90, observation.At(time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceUniFi, observation.SubjectIPv4, honeypot, observation.AttrDeviceClass, "honeypot")
	rec(observation.SourcePassiveARP, observation.SubjectMAC, gateway, observation.AttrIPBinding, honeypot)
	rec(observation.SourceUniFi, observation.SubjectMAC, gateway, observation.AttrHostname, gwName)
	rec(observation.SourcePassiveMDNS, observation.SubjectMAC, hiddenProxy, observation.AttrIPBinding, servedIP)
	rec(observation.SourceActiveTCP, observation.SubjectIPv4, servedIP, observation.AttrDeviceClass, "printer")
	rec(observation.SourcePassiveMDNS, observation.SubjectMAC, shownProxy, observation.AttrIPBinding, hiddenHost)
	rec(observation.SourcePassiveMDNS, observation.SubjectMAC, shownProxy, observation.AttrHostname, "synthetic-proxy")

	_, body := h.do(h.viewer, "GET", "/api/observations?limit=500", nil)
	for _, v := range []string{gateway, gwName, servedIP, shownProxy, "synthetic-proxy"} {
		if !strings.Contains(body, v) {
			t.Errorf("viewer lost %s, which only answers for a hidden target: %s", v, body)
		}
	}
	for _, v := range []string{honeypot, hiddenProxy, hiddenHost} {
		if strings.Contains(body, v) {
			t.Errorf("viewer sees hidden %s: %s", v, body)
		}
	}
}

// A visible device that takes over a hidden MAC's last-known address stays
// visible (QA's sequence on PR 33). The MAC exclusion keeps that address
// until the hidden device turns up elsewhere, so the address is hidden in
// the log for as long; the device now at it is not, for a viewer or for an
// operator reading without hidden devices.
func TestVisibleDeviceOnAHiddenMACsLastAddressStaysVisible(t *testing.T) {
	var reg *exclusion.Registry
	h := newExclusionHarness(t, func(o *Options) {
		reg = exclusion.New(o.Store, nil)
		o.Exclusions = reg
	})
	ctx := context.Background()
	const hiddenMAC, addr, newcomer, name = "02:00:00:00:30:03", "192.0.2.42", "00:00:5e:00:53:d3", "synthetic-newcomer"
	rec := func(src observation.Source, subject string, attr observation.Attribute, value string) {
		t.Helper()
		if _, err := observation.NewSink(string(src), h.st).Record(ctx, src, observation.SubjectMAC, subject, attr, value, 90, observation.At(time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceDHCPLeases, hiddenMAC, observation.AttrIPBinding, addr)
	if _, err := h.recon.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	code, ex := h.create(h.operator, map[string]any{"target": hiddenMAC, "reach": "hidden", "reason": "lab"})
	if code != http.StatusCreated {
		t.Fatalf("create → %d", code)
	}
	// Another exclusion reloads the registry, which saves the MAC's
	// last-known address.
	if code, _ := h.create(h.operator, map[string]any{"target": "198.51.100.200", "reach": "no-probe", "reason": "lab"}); code != http.StatusCreated {
		t.Fatalf("create unrelated → %d", code)
	}
	if got := reg.Addresses(ex.ID); !slices.Contains(got, addr) {
		t.Fatalf("hidden MAC's addresses = %v, want %s kept", got, addr)
	}
	rec(observation.SourcePassiveARP, newcomer, observation.AttrIPBinding, addr)
	rec(observation.SourcePassiveARP, newcomer, observation.AttrHostname, name)

	for who, tok := range map[string]string{"viewer": h.viewer, "operator": h.operator} {
		_, body := h.do(tok, "GET", "/api/observations?limit=500", nil)
		for _, v := range []string{newcomer, name} {
			if !strings.Contains(body, v) {
				t.Errorf("%s lost %s, now at the hidden MAC's old address: %s", who, v, body)
			}
		}
		if strings.Contains(body, hiddenMAC) {
			t.Errorf("%s sees the hidden MAC: %s", who, body)
		}
	}
}
