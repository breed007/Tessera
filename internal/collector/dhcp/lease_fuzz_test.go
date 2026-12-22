package dhcp

import "testing"

// FuzzParseLeaseLine feeds arbitrary lines through the lease file parser. A
// lease file is written by another program and may be damaged or truncated.
// Seeds are synthetic (documentation MACs, RFC 5737 addresses).
func FuzzParseLeaseLine(f *testing.F) {
	for _, s := range []string{
		"1767268800 00:00:5e:00:53:01 192.0.2.30 lab-host 01:00:00:5e:00:53:01",
		"0 00:00:5e:00:53:02 192.0.2.31 * *",
		"x y z", "", "1 2 3 4 5 6 7",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		parseLeaseLine(line)
	})
}
