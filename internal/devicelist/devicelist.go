// Package devicelist is the optional download of Ubiquiti's public device
// list, for UniFi product names and port counts (2.0 R1).
//
// Tessera ships no Ubiquiti data. When an operator turns the download on
// (unifi.device_list, Settings → Sources), Tessera fetches the list from
// Ubiquiti to its own data directory, at most once a week, validates it, and
// keeps the last good copy. With it off, nothing is fetched, any earlier copy
// is removed, and names and port counts come from the controller alone.
//
// The list's format is Ubiquiti's and unpublished. The parser reads only the
// fields below, tolerates everything else, and rejects a document that has
// none of them, so a changed format degrades to "no list", never to wrong
// names:
//
//	{ "devices": [ {
//	    "shortnames": [ "<model code>", ... ],
//	    "sysids":     [ "0x<hex>" or a number, ... ],
//	    "product":    { "name": "<product name>", "abbrev": "<short name>" },
//	    "unifi":      { "network": { "numberOfPorts": <n> } }
//	} ] }
package devicelist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
)

// URL is Ubiquiti's public device list. It is fetched only when the operator
// has opted in; tests serve a synthetic list locally and never reach it.
const URL = "https://static.ui.com/fingerprint/ui/public.json"

// MaxBytes caps a download and a cached copy. The list is a few megabytes; a
// response past this is not the list.
const MaxBytes int64 = 32 << 20

// Entry is what Tessera uses from one product in the list.
type Entry struct {
	Name  string // product name, shown as the device's model
	Ports int    // physical port count; 0 when the list does not say
}

// List is a parsed device list, indexed for lookup.
type List struct {
	byCode  map[string]Entry // normalized shortname → entry
	bySysID map[int]Entry
	byName  map[string]Entry // product name or abbreviation → entry
}

// Len is the number of model codes the list knows.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.byCode)
}

// ErrNotAList means a document parsed as JSON but carried no usable product.
var ErrNotAList = errors.New("devicelist: the document has no products in the expected format")

type deviceJSON struct {
	Shortnames []string          `json:"shortnames"`
	SysIDs     []json.RawMessage `json:"sysids"`
	Product    struct {
		Name   string `json:"name"`
		Abbrev string `json:"abbrev"`
	} `json:"product"`
	UniFi struct {
		Network struct {
			NumberOfPorts json.RawMessage `json:"numberOfPorts"`
		} `json:"network"`
	} `json:"unifi"`
}

// Parse reads and validates a device list from r, reading at most max bytes;
// a longer document is rejected rather than truncated.
func Parse(r io.Reader, max int64) (*List, error) {
	raw, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("devicelist: read: %w", err)
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("devicelist: larger than %d bytes", max)
	}
	var doc struct {
		Devices []json.RawMessage `json:"devices"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("devicelist: not JSON in the expected shape: %w", err)
	}
	l := &List{byCode: map[string]Entry{}, bySysID: map[int]Entry{}, byName: map[string]Entry{}}
	for _, rd := range doc.Devices {
		var d deviceJSON
		if json.Unmarshal(rd, &d) != nil {
			continue // one odd product does not spoil the list
		}
		name := strings.TrimSpace(d.Product.Name)
		if name == "" {
			name = strings.TrimSpace(d.Product.Abbrev)
		}
		if name == "" {
			continue
		}
		e := Entry{Name: name, Ports: positiveInt(d.UniFi.Network.NumberOfPorts)}
		for _, c := range d.Shortnames {
			if k := normCode(c); k != "" {
				if _, dup := l.byCode[k]; !dup {
					l.byCode[k] = e
				}
			}
		}
		for _, s := range d.SysIDs {
			if id, ok := sysID(s); ok {
				if _, dup := l.bySysID[id]; !dup {
					l.bySysID[id] = e
				}
			}
		}
		for _, n := range []string{name, d.Product.Abbrev} {
			if n = strings.TrimSpace(n); n != "" {
				if _, dup := l.byName[n]; !dup {
					l.byName[n] = e
				}
			}
		}
	}
	if len(l.byCode) == 0 && len(l.bySysID) == 0 {
		return nil, ErrNotAList
	}
	return l, nil
}

// Lookup finds the product for a controller's device record: its model code,
// its shortname, then its sysid. Codes compare without case or punctuation.
func (l *List) Lookup(model, shortname string, sysid int) (Entry, bool) {
	if l == nil {
		return Entry{}, false
	}
	for _, c := range []string{model, shortname} {
		if e, ok := l.byCode[normCode(c)]; ok && normCode(c) != "" {
			return e, true
		}
	}
	if sysid > 0 {
		if e, ok := l.bySysID[sysid]; ok {
			return e, true
		}
	}
	return Entry{}, false
}

// Ports returns the port count for a product name or abbreviation.
func (l *List) Ports(name string) (int, bool) {
	if l == nil {
		return 0, false
	}
	e, ok := l.byName[strings.TrimSpace(name)]
	return e.Ports, ok && e.Ports > 0
}

// normCode upper-cases a model code and drops everything but letters and
// digits, so "USW-Pro-XG" and "USWPROXG" meet.
func normCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sysID reads a sysid given as a number, a decimal string or a 0x-prefixed
// hexadecimal string.
func sysID(raw json.RawMessage) (int, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return 0, false
		}
		s = strings.ToLower(strings.TrimSpace(s))
		base := 10
		if strings.HasPrefix(s, "0x") {
			s, base = s[2:], 16
		}
		n, err := strconv.ParseInt(s, base, 32)
		return int(n), err == nil && n > 0
	}
	n := positiveInt(raw)
	return n, n > 0
}

func positiveInt(raw json.RawMessage) int {
	var f float64
	if json.Unmarshal(raw, &f) != nil || f <= 0 || f > 1<<20 {
		return 0
	}
	return int(f)
}

// active is the list in use, nil when the download is off or nothing good
// has been read yet.
var active atomic.Pointer[List]

// Active returns the list in use, or nil.
func Active() *List { return active.Load() }

// Use makes l the list in use (nil: none). The Source calls it; tests of
// the list's consumers call it with a parsed synthetic list.
func Use(l *List) { active.Store(l) }
