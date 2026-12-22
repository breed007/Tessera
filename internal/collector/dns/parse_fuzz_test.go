package dns

import "testing"

// FuzzDNSServerResponses feeds arbitrary bodies to each DNS server response
// parser: these are answers from a server on the network, not trusted input.
// Seeds are synthetic (RFC 5737 addresses, made-up names).
func FuzzDNSServerResponses(f *testing.F) {
	for _, s := range []string{
		`[{"domain":"nas.lab.example","answer":"192.0.2.20"}]`,
		"192.0.2.21 printer.lab.example\n# comment\n198.51.100.3 cam\n",
		`{"status":"ok","response":{"zones":[{"name":"lab.example"}]}}`,
		`{"status":"ok","response":{"records":[{"name":"nas.lab.example","type":"A","rData":{"ipAddress":"192.0.2.22"}}]}}`,
		`{"response":{"records":[{"rData":null}]}}`, `null`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseAdGuardRewrites(b)
		_, _ = parsePiholeHosts(b)
		_, _ = parseTechnitiumZones(b)
		_, _ = parseTechnitiumRecords(b)
	})
}
