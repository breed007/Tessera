package fixture

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/observation"
)

// A device identifier names one device as surely as a MAC (2.0 E4). Redaction
// replaces it with a valid identifier of the same kind, the same way every
// time it appears, so the redacted fixture still keys hosts as the original
// did.
func TestRedactReplacesDeviceIdentifiers(t *testing.T) {
	udn := "udn:00000000-0000-4000-8000-0000000000e4"
	key := observation.SSHFingerprintID([]byte("redaction test key"))
	f := &Fixture{
		Name: "device-ids",
		Observations: []Observation{
			{Source: "active_ssdp", SubjectType: "ipv4", Subject: "192.0.2.5", Attribute: "device_id", Value: udn, Confidence: 90},
			{Source: "active_ssh_hostkey", SubjectType: "ipv4", Subject: "192.0.2.5", Attribute: "device_id", Value: key, Confidence: 70},
			{Source: "manual", SubjectType: "host", Subject: udn, Attribute: "model", Value: "x", Confidence: 100},
		},
		Expect: Expect{Hosts: []map[string]string{{"stable_id": udn}}},
	}
	NewRedactor().Redact(f)
	blob, _ := json.Marshal(f)
	for _, bad := range []string{udn, key} {
		if strings.Contains(string(blob), bad) {
			t.Errorf("redacted fixture still contains %q", bad)
		}
	}
	got := []string{f.Observations[0].Value, f.Observations[1].Value, f.Observations[2].Subject, f.Expect.Hosts[0]["stable_id"]}
	for _, v := range got {
		if !observation.IsDeviceIDKey(v) {
			t.Errorf("%q is not a valid device identifier", v)
		}
	}
	if got[0] != got[2] || got[0] != got[3] {
		t.Errorf("one UDN redacted three ways: %v", got)
	}
	if got[0] == got[1] {
		t.Errorf("two identifiers redacted to one: %v", got)
	}
}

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
// contains it. (Not "nas": that is a device-class word, which free text keeps.)
func TestScrubTextHandlesOverlappingNames(t *testing.T) {
	r := NewRedactor()
	shortName := r.host("vault")
	longName := r.host("vault-backup")
	got := r.scrubText("connected to vault-backup via vault")
	if strings.Contains(got, "vault") {
		t.Errorf("scrub left an original name: %q", got)
	}
	if !strings.Contains(got, longName) || !strings.Contains(got, shortName) {
		t.Errorf("scrub lost a replacement: %q (want %s and %s)", got, shortName, longName)
	}
}

// ── regressions from the 1.1 review ─────────────────────────────────────────

// IPv6 must be renumbered, not passed through. The first redactor only parsed
// dotted quads and let a contributor's ISP prefix into a "redacted" fixture.
func TestRedactRenumbersIPv6(t *testing.T) {
	f := &Fixture{Observations: []Observation{
		{Source: "unifi", SubjectType: "ipv6", Subject: "2601:648:8a00:1234:1c2e:aabb:ccdd:eeff",
			Attribute: "liveness", Value: "up", Confidence: 90},
		{Source: "unifi", SubjectType: "ipv6", Subject: "2601:648:8a00:1234:1c2e:aabb:ccdd:0001",
			Attribute: "liveness", Value: "up", Confidence: 90},
		{Source: "unifi", SubjectType: "ipv6", Subject: "2601:648:8a00:9999::7",
			Attribute: "liveness", Value: "up", Confidence: 90},
	}}
	NewRedactor().Redact(f)
	blob, _ := json.Marshal(f)
	if strings.Contains(string(blob), "2601:648") {
		t.Fatalf("IPv6 prefix survived redaction: %s", blob)
	}
	// Two hosts on one /64 and one on another: grouping must survive.
	nets := map[string]bool{}
	for _, o := range f.Observations {
		if !strings.HasPrefix(o.Subject, "2001:db8:") {
			t.Errorf("IPv6 not in the documentation range: %q", o.Subject)
		}
		nets[o.Subject[:strings.LastIndex(o.Subject, "::")]] = true
	}
	if len(nets) != 2 {
		t.Errorf("distinct /64s after redaction = %d, want 2 (%v)", len(nets), nets)
	}
}

// A MAC in a shape the parser does not accept is replaced, never returned as-is.
func TestRedactNeverPassesAMACThrough(t *testing.T) {
	r := NewRedactor()
	for _, in := range []string{"A8-51-AB-8A-6F-6B", "a851.ab8a.6f6b", "not a mac at all", "a8:51:ab"} {
		out := r.mac(in)
		if out == in || strings.Contains(strings.ToLower(out), "6f6b") || strings.Contains(strings.ToLower(out), "6f:6b") {
			t.Errorf("mac(%q) = %q — original leaked", in, out)
		}
	}
	// Dash and colon spellings of one address must map to the same replacement.
	if r.mac("a8-51-ab-8a-6f-6b") != r.mac("A8:51:AB:8A:6F:6B") {
		t.Error("the same MAC in two spellings got two replacements")
	}
}

// An address quoted inside a banner must be rewritten to the SAME replacement
// its subject got — otherwise the fixture both leaks it and breaks bijection.
func TestRedactScrubsAddressesInsideFreeText(t *testing.T) {
	f := &Fixture{Observations: []Observation{
		{Source: "passive_arp", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
			Attribute: "ip_binding", Value: "192.168.60.121", Confidence: 95},
		{Source: "passive_ssdp", SubjectType: "ipv4", Subject: "192.168.60.121",
			Attribute: "service_banner", Value: "LOCATION: http://192.168.60.121:8080/desc.xml from a8:51:ab:8a:6f:6b", Confidence: 60},
		// An address that appears ONLY inside free text, never as a subject.
		{Source: "active_tcp", SubjectType: "ipv4", Subject: "192.168.60.121",
			Attribute: "service_banner", Value: "upstream 192.168.60.1 via 10.0.0.9", Confidence: 60},
	}}
	NewRedactor().Redact(f)
	blob := string(mustJSON(t, f))
	for _, bad := range []string{"192.168.60.121", "192.168.60.1", "10.0.0.9", "8a:6f:6b"} {
		if strings.Contains(blob, bad) {
			t.Errorf("free text still contains %q", bad)
		}
	}
	// Bijection: the subject and the quoted copy must agree.
	subj := f.Observations[1].Subject
	if !strings.Contains(f.Observations[1].Value, subj) {
		t.Errorf("subject %q and its quoted copy diverged: %q", subj, f.Observations[1].Value)
	}
	// And a replacement must not be re-redacted on the next pass over the text.
	if strings.Count(f.Observations[1].Value, "10.10.") != 1 {
		t.Errorf("replacement was itself rewritten: %q", f.Observations[1].Value)
	}
}

// NetBIOS reports names in uppercase; mDNS in lowercase. One machine, one
// placeholder, and the uppercase echo must not survive in a banner.
func TestRedactHostnamesCaseInsensitively(t *testing.T) {
	f := &Fixture{Observations: []Observation{
		{Source: "passive_mdns", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
			Attribute: "hostname", Value: "nas.local", Confidence: 80},
		{Source: "active_ntlm", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
			Attribute: "hostname", Value: "NAS.LOCAL", Confidence: 78},
		{Source: "active_ntlm", SubjectType: "mac", Subject: "a8:51:ab:8a:6f:6b",
			Attribute: "service_banner", Value: "NTLM target: NAS.LOCAL", Confidence: 75},
	}}
	NewRedactor().Redact(f)
	if f.Observations[0].Value != f.Observations[1].Value {
		t.Errorf("case variants of one hostname got two placeholders: %q vs %q",
			f.Observations[0].Value, f.Observations[1].Value)
	}
	if strings.Contains(strings.ToLower(f.Observations[2].Value), "nas") {
		t.Errorf("uppercase hostname echo survived in banner: %q", f.Observations[2].Value)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
