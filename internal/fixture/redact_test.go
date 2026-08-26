package fixture

import (
	"encoding/json"
	"strings"
	"testing"
)

// A fixture as it would arrive from a live capture, carrying everything a real
// network leaks: a real MAC, real addresses across two subnets, a person's
// hostname, that hostname echoed inside a banner, and operator annotations.
func liveFixture() *Fixture {
	return &Fixture{
		Name: "live",
		Observations: []Observation{
			{Source: "passive_arp", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
				Attribute: "ip_binding", Value: "192.168.60.121", Confidence: 95},
			{Source: "passive_arp", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
				Attribute: "oui_vendor", Value: "Apple, Inc.", Confidence: 90},
			{Source: "passive_dhcp", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
				Attribute: "hostname", Value: "jasons-macbook", Confidence: 80},
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "192.168.60.121",
				Attribute: "service_banner", Value: "tcp/22|SSH-2.0-OpenSSH_9.6p1 jasons-macbook", Confidence: 75},
			{Source: "unifi", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
				Attribute: "switch_port", Value: "f0:9f:c2:11:22:33/5", Confidence: 95},
			// A second host on a DIFFERENT subnet, to prove grouping survives.
			{Source: "passive_arp", SubjectType: "mac", Subject: "b8:27:eb:01:02:03",
				Attribute: "ip_binding", Value: "192.168.10.50", Confidence: 95},
			// Operator annotations — dropped, not renamed.
			{Source: "manual", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
				Attribute: "notes", Value: "kids room, do not reboot", Confidence: 100},
			{Source: "manual", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
				Attribute: "display_name", Value: "Jason's MacBook", Confidence: 100},
		},
		Expect: Expect{Hosts: []map[string]string{
			{"stable_id": "mac:a8:51:ab:8a:6f:6b", "hostname": "jasons-macbook", "device_class": "computer"},
		}},
	}
}

// THE TEST THAT MATTERS: nothing identifying may survive, anywhere in the file.
func TestRedactLeavesNoIdentifiers(t *testing.T) {
	f := liveFixture()
	NewRedactor().Redact(f)

	blob, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(blob)

	forbidden := []string{
		"a8:51:ab:8a:6f:6b", // the full MAC
		"8a:6f:6b",          // its device half alone
		"192.168.60.121", "192.168.10.50",
		"jasons-macbook", "Jason", "kids room",
		"11:22:33", // the switch MAC's device half
	}
	for _, bad := range forbidden {
		if strings.Contains(serialized, bad) {
			t.Errorf("redacted fixture still contains %q", bad)
		}
	}
}

// Redaction must not destroy what identification reasons about.
func TestRedactPreservesSignal(t *testing.T) {
	f := liveFixture()
	NewRedactor().Redact(f)
	blob, _ := json.Marshal(f)
	s := string(blob)

	// The OUI names the vendor and is shared by millions of devices.
	if !strings.Contains(s, "a8:51:ab") {
		t.Error("the OUI was destroyed — the vendor signal is gone")
	}
	if !strings.Contains(s, "Apple, Inc.") {
		t.Error("the vendor string was scrubbed; it is not an identifier")
	}
	// A banner's protocol content is signal; only the embedded hostname is not.
	if !strings.Contains(s, "OpenSSH_9.6p1") {
		t.Error("the OpenSSH version was scrubbed — that is the release signal")
	}
	if !strings.Contains(s, "switch_port") || !strings.Contains(s, "/5") {
		t.Error("the switch port number was lost")
	}
}

// A bijective rename: relationships the fold depends on must survive.
func TestRedactKeepsMappingsConsistent(t *testing.T) {
	f := liveFixture()
	NewRedactor().Redact(f)

	var mac, boundIP, bannerSubject string
	for _, o := range f.Observations {
		switch o.Attribute {
		case "ip_binding":
			if o.Confidence == 95 && mac == "" {
				mac, boundIP = o.Subject, o.Value
			}
		case "service_banner":
			bannerSubject = o.Subject
		}
	}
	if mac == "" || boundIP == "" {
		t.Fatal("binding lost entirely")
	}
	// The banner was observed on the address that MAC binds; still must be.
	if bannerSubject != boundIP {
		t.Errorf("binding broken: banner on %q but MAC binds %q", bannerSubject, boundIP)
	}
	// The expectation's stable_id must track the renamed MAC.
	if got := f.Expect.Hosts[0]["stable_id"]; got != "mac:"+mac {
		t.Errorf("expect stable_id = %q, want mac:%s", got, mac)
	}
}

// Two subnets must stay two subnets, or the reconciler groups differently and
// the fixture stops testing what it was captured to test.
func TestRedactPreservesSubnetStructure(t *testing.T) {
	f := liveFixture()
	NewRedactor().Redact(f)

	nets := map[string]bool{}
	for _, o := range f.Observations {
		if o.Attribute == "ip_binding" {
			ip := o.Value
			if i := strings.LastIndex(ip, "."); i > 0 {
				nets[ip[:i]] = true
			}
		}
	}
	if len(nets) != 2 {
		t.Errorf("distinct networks after redaction = %d, want 2 (%v)", len(nets), nets)
	}
}

// Operator annotations are dropped, never renamed — prose cannot be made safe.
func TestRedactDropsOperatorAnnotations(t *testing.T) {
	f := liveFixture()
	NewRedactor().Redact(f)
	for _, o := range f.Observations {
		switch o.Attribute {
		case "notes", "display_name", "tags":
			t.Errorf("operator annotation survived redaction: %s = %q", o.Attribute, o.Value)
		}
	}
	if _, ok := f.Expect.Hosts[0]["display_name"]; ok {
		t.Error("expectation still asserts a display_name that was dropped")
	}
}

// The flag is what a reviewer trusts when accepting a contributed fixture.
func TestRedactSetsTheFlag(t *testing.T) {
	f := liveFixture()
	if f.Redacted {
		t.Fatal("fixture claims redacted before redaction")
	}
	NewRedactor().Redact(f)
	if !f.Redacted {
		t.Error("Redact did not set the flag reviewers rely on")
	}
}

// Scrubbing longest-first: a short hostname must not corrupt a longer one that
// contains it.
func TestScrubTextHandlesOverlappingNames(t *testing.T) {
	r := NewRedactor()
	shortName := r.host("nas")
	longName := r.host("nas-backup")
	got := r.scrubText("connected to nas-backup via nas")
	if strings.Contains(got, "nas-backup") || strings.Contains(got, "nas ") {
		t.Errorf("scrub left an original name: %q", got)
	}
	if !strings.Contains(got, longName) || !strings.Contains(got, shortName) {
		t.Errorf("scrub lost a replacement: %q (want %s and %s)", got, shortName, longName)
	}
}
