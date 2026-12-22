package unifi

import "testing"

// FuzzSettingSections feeds arbitrary controller settings bodies through the
// honeypot decoder. It must never panic, never report honeypots it says it
// did not find, and never return an address that is not valid. Seeds are
// synthetic (RFC 5737 addresses, made-up network ids).
func FuzzSettingSections(f *testing.F) {
	for _, s := range []string{
		`{"data":[{"key":"device_guard","enabled":true,"decoys":[{"ip_address":"192.0.2.9","network_id":"net-a"}]},{"key":"ips","honeypot":[]}]}`,
		`{"data":[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"198.51.100.7","network_id":"net-b"}]}]}`,
		`{"data":[{"key":"ips","honeypot_enabled":"yes","honeypot":"none"}]}`,
		`{"data":[{"key":"device_guard","decoys":[{"ip_address":"203.0.113.300"}]}]}`,
		`{"data":[]}`, `{"data":null}`, `[]`, `{}`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := decodeSettingSections(b)
		if err != nil {
			return
		}
		hps, found := parseHoneypots(s)
		if !found && len(hps) > 0 {
			t.Fatalf("not found but %d honeypots", len(hps))
		}
		for _, h := range hps {
			if !h.Addr.IsValid() {
				t.Fatal("invalid address returned")
			}
		}
		mapHoneypots(hps)
	})
}
