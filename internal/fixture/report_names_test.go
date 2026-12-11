package fixture

import (
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/observation"
)

// All values below are synthetic: RFC 5737 addresses, the RFC 7042
// documentation MAC range, invented names.

// namesInput is one device with its own hostname and a banner that can quote
// names, plus a disagreement about its OS.
func namesInput(ownHost, banner string) ReportInput {
	const mac = "00:00:5e:00:53:01"
	o := func(id int64, src observation.Source, st observation.SubjectType, s string, a observation.Attribute, v string) observation.Observation {
		return observation.Observation{ID: id, ObservedAt: reportT0, Source: src, SubjectType: st, Subject: s, Attribute: a, Value: v, Confidence: 80}
	}
	return ReportInput{
		StableID: "mac:" + mac,
		Observations: []observation.Observation{
			o(1, observation.SourceActiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, "192.0.2.10"),
			o(2, observation.SourcePassiveDHCP, observation.SubjectMAC, mac, observation.AttrHostname, ownHost),
			o(3, observation.SourceActiveTCP, observation.SubjectIPv4, "192.0.2.10", observation.AttrServiceBanner, banner),
			o(4, observation.SourceActiveTCP, observation.SubjectIPv4, "192.0.2.10", observation.AttrOSGuess, "Ubuntu Linux"),
			o(5, observation.SourceActiveMDNS, observation.SubjectMAC, mac, observation.AttrModel, "Pixel 7"),
		},
		Corrections: []Correction{{Attribute: "os_guess", Operator: "Ubuntu", Tessera: "Linux", Source: "active_tcp"}},
		Version:     "test",
	}
}

// A device's own OS evidence can quote its hostname, the way an SNMP system
// description does. The evidence must not vouch for the name it quotes.
func TestReportRemovesHostnameQuotedByItsOwnOS(t *testing.T) {
	for _, os := range []string{"Linux zebhost 5.10.0", "Ubuntu Linux"} {
		in := namesInput("zebhost", "tcp/22|SSH-2.0-OpenSSH_8.9p1 zebhost")
		in.Observations[3].Value = os
		if b := string(mustJSON(t, NewReport(in))); strings.Contains(strings.ToLower(b), "zebhost") {
			t.Errorf("own OS %q: the hostname leaks: %s", os, b)
		}
	}
}

// A one-word name is removed even when some value on the network (a typed
// model, a firmware string) contains the same word.
func TestReportRemovesNamesThatNetworkValuesContain(t *testing.T) {
	cases := []struct {
		name, own, banner string
		known             []string
		model, firmware   string // the device's own values, which contain the name
		secret            string
	}{
		{"neighbor's first name in a typed model", "porchcam", "tcp/445|share owned by brennick", []string{"brennick"}, "Brennick's iPhone", "", "brennick"},
		{"neighbor's two-word display name", "porchcam", "tcp/80|Brennick iPhone backup", []string{"Brennick iPhone"}, "iPhone", "", "brennick"},
		{"neighbor's dotted name and its short label", "porchcam", "tcp/445|owner brennick.home and brennick", []string{"brennick.home"}, "Brennick's iPhone", "", "brennick"},
		{"neighbor named after a firmware word", "porchcam", "tcp/80|kestrow admin", []string{"kestrow"}, "Pixel 7", "kestrow-fw 1.2", "kestrow"},
		{"own name with a listed OS word", "ubuntu-zeb", "tcp/22|SSH-2.0-OpenSSH_8.9p1 on ubuntu-zeb", nil, "Pixel 7", "", "zeb"},
		{"own name with a listed model word", "pixel-zeb", "tcp/80|pixel-zeb ready", nil, "Pixel 7", "", "zeb"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := namesInput(c.own, c.banner)
			in.Known = c.known
			in.Observations[4].Value = c.model
			if c.firmware != "" {
				fw := in.Observations[4]
				fw.ID, fw.Attribute, fw.Value = 6, observation.AttrFirmware, c.firmware
				in.Observations = append(in.Observations, fw)
			}
			b := string(mustJSON(t, NewReport(in)))
			if strings.Contains(strings.ToLower(b), c.secret) {
				t.Errorf("%q leaks: %s", c.secret, b)
			}
		})
	}
}

// An operator can type a neighbor's name into an answer, and the evidence
// can carry it too (an SNMP description). The answer is redacted like the
// evidence, not kept as typed.
func TestReportRemovesNeighborNameFromOperatorAnswer(t *testing.T) {
	in := namesInput("porchcam", "tcp/80|ready")
	in.Known = []string{"Vex Lab"}
	in.Observations[3].Value = "Linux Vex Lab 6.1"
	in.Corrections[0].Operator = "Debian on Vex Lab"
	if b := string(mustJSON(t, NewReport(in))); strings.Contains(strings.ToLower(b), "vex lab") {
		t.Errorf("the neighbor's name survives: %s", b)
	}
}

// A neighbor named after a listed product word does not rewrite the
// device's own model.
func TestReportKeepsListedProductWords(t *testing.T) {
	in := namesInput("porchcam", "tcp/80|Pixel 7 cast pixel")
	in.Known = []string{"pixel"}
	for _, o := range NewReport(in).Fixture.Observations {
		if o.Attribute == "model" && o.Value != "Pixel 7" {
			t.Errorf("model = %q, want Pixel 7", o.Value)
		}
	}
}
