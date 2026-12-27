// Package devicelist is the optional download of Ubiquiti's public device
// list, for UniFi product names and port counts (2.0 R1).
//
// Tessera ships no Ubiquiti data. When an operator turns the download on
// (unifi.device_list, Settings → Sources), Tessera fetches the list from
// Ubiquiti to its own data directory, at most once a week, validates it, and
// keeps the last good copy. With it off, nothing is fetched, any earlier copy
// is removed, and names and port counts come from the controller alone.
//
// The list's format is Ubiquiti's and unpublished. Read from outside, it is
// {"devices": [...]} with about two thousand product records; the parser
// reads only the fields below, all optional, tolerates everything else, and
// rejects a document that yields no product at all, so a changed format
// degrades to "no list", never to wrong names:
//
//	{ "devices": [ {
//	    "sku":        "<product sku>",
//	    "shortnames": [ "<short code>", ... ],
//	    "sysid":      "<id>",  "sysids": [ "<id>", ... ]   (hex string or number)
//	    "product":    { "name": "<product name>", "abbrev": "<short name>" },
//	    "unifi":      { "network": { "model": "<the controller's model code>",
//	                                 "numberOfPorts": <n>,
//	                                 "ports": { "<kind>": <n> | [ ... ], ... } } }
//	} ] }
//
// A controller's model code is matched on unifi.network.model first (it is
// the code stat/device reports, not the sku), then on sku and shortnames.
// numberOfPorts is on some records only; many products have no port count,
// and some have no "unifi" object at all. Where numberOfPorts is missing,
// unifi.network.ports supplies the count (patch panels carry only this): a
// number under a key counts that many ports, a list counts its items, and
// any other value is skipped. A ports value that is not an object, or that
// yields nothing, leaves the count unknown.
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
	byModel  map[string]Entry // normalized unifi.network.model → entry
	byAlt    map[string]Entry // normalized sku or shortname → entry
	bySysID  map[int]Entry
	byName   map[string]Entry // product name or abbreviation → entry
	products int
}

// Len is the number of products the list holds.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return l.products
}

// ErrNotAList means a document parsed as JSON but carried no usable product.
var ErrNotAList = errors.New("devicelist: the document has no products in the expected format")

type deviceJSON struct {
	SKU        string            `json:"sku"`
	Shortnames []string          `json:"shortnames"`
	SysID      json.RawMessage   `json:"sysid"`
	SysIDs     []json.RawMessage `json:"sysids"`
	Product    struct {
		Name   string `json:"name"`
		Abbrev string `json:"abbrev"`
	} `json:"product"`
	UniFi *struct {
		Network *struct {
			Model         string          `json:"model"`
			NumberOfPorts json.RawMessage `json:"numberOfPorts"`
			Ports         json.RawMessage `json:"ports"`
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
	l := &List{byModel: map[string]Entry{}, byAlt: map[string]Entry{}, bySysID: map[int]Entry{}, byName: map[string]Entry{}}
	indexed := false
	put := func(m map[string]Entry, k string, e Entry) {
		if k = normCode(k); k != "" {
			indexed = true
			if _, dup := m[k]; !dup {
				m[k] = e
			}
		}
	}
	for _, rd := range doc.Devices {
		var d deviceJSON
		var typeErr *json.UnmarshalTypeError
		if err := json.Unmarshal(rd, &d); err != nil && !errors.As(err, &typeErr) {
			continue // one odd product does not spoil the list
		}
		name := strings.TrimSpace(d.Product.Name)
		if name == "" {
			name = strings.TrimSpace(d.Product.Abbrev)
		}
		if name == "" {
			continue
		}
		e := Entry{Name: name}
		indexed = false
		if d.UniFi != nil && d.UniFi.Network != nil {
			e.Ports = positiveInt(d.UniFi.Network.NumberOfPorts)
			if e.Ports == 0 {
				e.Ports = portsCount(d.UniFi.Network.Ports)
			}
			put(l.byModel, d.UniFi.Network.Model, e)
		}
		put(l.byAlt, d.SKU, e)
		for _, c := range d.Shortnames {
			put(l.byAlt, c, e)
		}
		for _, s := range append([]json.RawMessage{d.SysID}, d.SysIDs...) {
			if id, ok := sysID(s); ok {
				indexed = true
				if _, dup := l.bySysID[id]; !dup {
					l.bySysID[id] = e
				}
			}
		}
		if !indexed {
			continue // nothing a controller reports could find it
		}
		for _, n := range []string{name, d.Product.Abbrev} {
			if n = strings.TrimSpace(n); n != "" {
				if _, dup := l.byName[n]; !dup {
					l.byName[n] = e
				}
			}
		}
		l.products++
	}
	if l.products == 0 {
		return nil, ErrNotAList
	}
	return l, nil
}

// Lookup finds the product for a controller's device record: its model code
// or shortname against unifi.network.model, then against sku and shortnames,
// then its sysid. Codes compare without case or punctuation.
func (l *List) Lookup(model, shortname string, sysid int) (Entry, bool) {
	if l == nil {
		return Entry{}, false
	}
	for _, m := range []map[string]Entry{l.byModel, l.byAlt} {
		for _, c := range []string{model, shortname} {
			if k := normCode(c); k != "" {
				if e, ok := m[k]; ok {
					return e, true
				}
			}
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

// portsCount reads a port count from unifi.network.ports, an object of port
// kinds: a number counts that many ports, a list counts its items. Anything
// else, including a ports value that is not an object, counts nothing; the
// result is 0 when it is not a plausible count.
func portsCount(raw json.RawMessage) int {
	var kinds map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &kinds) != nil {
		return 0
	}
	n := 0
	for _, v := range kinds {
		var list []json.RawMessage
		switch {
		case positiveInt(v) > 0:
			n += positiveInt(v)
		case json.Unmarshal(v, &list) == nil:
			n += len(list)
		}
	}
	if n > 1<<20 {
		return 0
	}
	return n
}

// active is the list in use, nil when the download is off or nothing good
// has been read yet.
var active atomic.Pointer[List]

// Active returns the list in use, or nil.
func Active() *List { return active.Load() }

// Use makes l the list in use (nil: none). The Source calls it; tests of
// the list's consumers call it with a parsed synthetic list.
func Use(l *List) { active.Store(l) }
