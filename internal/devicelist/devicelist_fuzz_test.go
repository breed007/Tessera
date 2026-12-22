package devicelist

import (
	"bytes"
	"testing"
)

// FuzzParse feeds arbitrary documents through the device-list parser, which
// reads a file downloaded from the internet. It must never panic, and a list
// it accepts must answer lookups. Seeds are made-up products.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`{"devices":[{"sku":"ZX-1","shortnames":["ZX1"],"sysid":"0xed2a","sysids":[1,"0x1"],"product":{"name":"Example Switch","abbrev":"ES"},"unifi":{"network":{"model":"ES24","numberOfPorts":24}}}]}`,
		`{"devices":[{"product":{"abbrev":"Only Abbrev"},"sysid":42}]}`,
		`{"devices":[{"product":{"name":"Odd"},"sysid":"zz","unifi":{"network":{"numberOfPorts":"many"}}}]}`,
		`{"devices":[null,1,"x",{}]}`, `{"devices":{}}`, `[]`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := Parse(bytes.NewReader(b), 1<<20)
		if err != nil {
			return
		}
		if l.Len() == 0 {
			t.Fatal("accepted a list with no products")
		}
		l.Lookup("ES24", "ZX1", 1)
		l.Lookup("", "", 0)
		l.Ports("Example Switch")
	})
}
