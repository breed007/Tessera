package fixture

import (
	"strings"
	"testing"
)

// THE F2 LEAK TEST. Every identifier shape the 1.1.2 redactor let through, fed
// in at once; none of the originals may survive anywhere in the serialized
// fixture, and device-class words must come out exactly as they went in.
// All values are synthetic: RFC 5737 and ULA addresses, the RFC 7042
// documentation MAC range, invented names.
func TestRedactLeakSweep(t *testing.T) {
	const subjMAC = "00:00:5e:00:53:01"
	f := &Fixture{
		Name:        "leak-sweep",
		Description: "Captured from a live install: printer · Linux · zoë 198.51.100.7, link fe80::1: down",
		Note:        "élodie-pc sits next to it",
		Observations: []Observation{
			{Source: "passive_dhcp", SubjectType: "mac", Subject: subjMAC,
				Attribute: "ip_binding", Value: "198.51.100.7", Confidence: 95},
			// Registered hostnames: non-ASCII at either end, a short name, a
			// device-class word, and one that collides with a replacement.
			{Source: "passive_dhcp", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "vault", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "host-1", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "élodie-pc", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "Zoë", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "printer", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "nas", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "router", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "camera", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "server", Confidence: 80},
			{Source: "passive_mdns", SubjectType: "mac", Subject: subjMAC,
				Attribute: "hostname", Value: "İstanbul-tv", Confidence: 80},
			// Free text quoting all of it.
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/80|upstream fd12:3456:789a:1::5 via [fd12:3456:789a:2::9]:8080 and ::ffff:203.0.113.44", Confidence: 75},
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/23|switch 0000.5e00.5311 port 3, peer 00005E005312, uplink 00-00-5E-00-53-13", Confidence: 75},
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/8080|Élodie-PC and ZOË logged in from 198.051.100.007 and 203.000.113.009", Confidence: 75},
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/445|NetBIOS vault, DNS vault.smithfamily.example.", Confidence: 75},
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/9100|printer ready; class router / gateway or media / TV device, nas share on server", Confidence: 75},
			// A device-class word is evidence alone, an identifier as the
			// first label of a dotted name.
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/139|NAS.alder.example, printer.birch.example, Router.cedar.example, camera.dogwood.example, SERVER.elm.example", Confidence: 75},
			// An IPv6 address followed by a colon, and one with a zone. The
			// first is the link-local form of a documentation MAC (EUI-64).
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/179|peer fe80::200:5eff:fe00:5321: refused, via fe80::200:5eff:fe00:5322%eth-kids", Confidence: 75},
			// A decimal serial, version quads, a real address, and a
			// hostname whose capital İ lower-cases to a shorter byte form.
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/8443|serial 123456789012 firmware 1.2.3.4 version: 2.0.0.1 from 203.0.113.77, İSTANBUL-TV online", Confidence: 75},
			{Source: "active_tcp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "tcp/21|vault talks to host-1", Confidence: 75},
			{Source: "passive_snmp", SubjectType: "ipv4", Subject: "198.51.100.7", Attribute: "service_banner",
				Value: "udp/161|sysObjectID 1.3.6.1.4.1.8072.3.2.10", Confidence: 75},
		},
	}
	NewRedactor().Redact(f)
	blob := strings.ToLower(string(mustJSON(t, f)))

	for _, bad := range []string{
		"fd12:3456", "203.0.113.44", "203.000.113.009", "203.0.113.9",
		"198.51.100.7", "198.051.100.007",
		"00:53:01", "5e00.5311", "5311", "00005e005312", "5312", "53-13", "53:13",
		"élodie", "zoë", "vault", "smithfamily",
		"alder", "birch", "cedar", "dogwood", "elm.example",
		"fe80", "5eff:fe00", "eth-kids",
		"123456", "12:34:56", "203.0.113.77", "istanbul",
	} {
		if strings.Contains(blob, bad) {
			t.Errorf("redacted fixture still contains %q", bad)
		}
	}

	value := func(i int) string { return f.Observations[i].Value }
	byValue := map[string]string{}
	for _, o := range f.Observations {
		if o.Attribute == "service_banner" {
			byValue[o.Value[:strings.Index(o.Value, "|")]] = o.Value
		}
	}
	// Vocabulary words are evidence, not identifiers.
	if got, want := byValue["tcp/9100"], "tcp/9100|printer ready; class router / gateway or media / TV device, nas share on server"; got != want {
		t.Errorf("vocabulary text changed:\n got %q\nwant %q", got, want)
	}
	if !strings.Contains(f.Description, "printer · Linux") {
		t.Errorf("description lost its vocabulary words: %q", f.Description)
	}
	// One pass: the real host named host-1 and the replacement host-1 are
	// different machines, and the replacement must not be rewritten again.
	vault, host1 := value(1), value(2)
	if got, want := byValue["tcp/21"], "tcp/21|"+vault+" talks to "+host1; got != want {
		t.Errorf("replacement rewritten: got %q, want %q", got, want)
	}
	// A quad right after a version word is a version.
	if v := byValue["tcp/8443"]; !strings.Contains(v, "firmware 1.2.3.4 version: 2.0.0.1") {
		t.Errorf("version quads were rewritten: %q", v)
	}
	// An OID is not an address.
	if !strings.Contains(byValue["udp/161"], "1.3.6.1.4.1.8072.3.2.10") {
		t.Errorf("OID was rewritten: %q", byValue["udp/161"])
	}
	// The OUI is signal and stays.
	if !strings.Contains(byValue["tcp/23"], "00:00:5e:") {
		t.Errorf("MAC OUI lost: %q", byValue["tcp/23"])
	}
}
