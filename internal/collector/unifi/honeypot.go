package unifi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/observation"
)

// Honeypot is one honeypot address the controller declares (2.0 E3). The
// gateway logs any connection to it as a security detection against the
// connecting client, so Tessera must never send it a packet.
type Honeypot struct {
	Addr      netip.Addr
	NetworkID string // the controller's id for the network it sits on
	Enabled   bool   // the section's honeypot_enabled flag
}

// HoneypotSync receives the controller's honeypot list after every poll that
// read it. The app wires it to the exclusion registry. It is never called when
// the list could not be read, so a controller outage keeps the last-known
// exclusions instead of lifting them.
type HoneypotSync interface {
	SyncHoneypots(ctx context.Context, hps []Honeypot) error
}

// Confidence for a decoy synthesized from the controller's configuration: the
// operator placed it there, so the class is a stated fact, not an inference.
const (
	confDecoyClass = 95
	confDecoyModel = 90
)

// decoyModel is the model shown for a controller-declared honeypot.
const decoyModel = "Gateway honeypot"

// fetchHoneypots reads the honeypot configuration from rest/setting. found is
// false when the response declared no honeypot list in either known shape (an
// older network application, or an account that cannot see it); the caller
// then keeps what it had rather than reading the absence as "no honeypots".
func (c *Client) fetchHoneypots(ctx context.Context) (hps []Honeypot, found bool, err error) {
	body, err := c.get(ctx, c.siteAPI("/rest/setting"))
	if err != nil {
		return nil, false, err
	}
	sections, err := decodeSettingSections(body)
	if err != nil {
		return nil, false, err
	}
	hps, found = parseHoneypots(sections)
	return hps, found, nil
}

// decodeSettingSections decodes rest/setting one section at a time. Only the
// two sections that carry the honeypot are decoded, and only their flag and
// list; an odd field type anywhere else must not cost the honeypot read.
//
// The list is held to a strict standard, because reading it wrong lifts an
// exclusion: it is an answer only when it is a JSON array whose every element
// is an object with a readable address. Missing, null, any other type, or a single
// bad element leaves the section unanswered (nil list), or marks it
// Malformed, and the caller keeps the last-known exclusions. Only a
// well-formed array, empty or not, may change them.
func decodeSettingSections(body []byte) ([]settingSectionDTO, error) {
	var raw []json.RawMessage
	if err := decodeData(body, &raw); err != nil {
		return nil, err
	}
	var out []settingSectionDTO
	for _, r := range raw {
		var fields map[string]json.RawMessage
		var key string
		if json.Unmarshal(r, &fields) != nil || json.Unmarshal(fields["key"], &key) != nil {
			continue
		}
		s := settingSectionDTO{Key: key}
		var listKey string
		switch key {
		case sectionIPS:
			listKey = "honeypot"
			s.HoneypotEnabled = boolField(fields["honeypot_enabled"])
		case sectionDeviceGuard:
			listKey = "decoys"
			s.Enabled = boolField(fields["enabled"])
		default:
			continue
		}
		list, ok := strictList(fields[listKey])
		switch {
		case !ok:
			s.Malformed = true
		case key == sectionIPS:
			s.Honeypot = list
		default:
			s.Decoys = list
		}
		out = append(out, s)
	}
	return out, nil
}

// strictList reads a honeypot list. It returns (nil, true) for a missing or
// null list (no answer), (list, true) for a well-formed array, and
// (nil, false) for anything else. It is strict only on the address: every
// element must be an object whose ip_address is a single address. Other
// fields are read when they can be and ignored when they cannot.
func strictList(raw json.RawMessage) (*[]honeypotDTO, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, true
	}
	var elems []json.RawMessage
	if raw[0] != '[' || json.Unmarshal(raw, &elems) != nil {
		return nil, false
	}
	list := make([]honeypotDTO, 0, len(elems))
	for _, e := range elems {
		var f map[string]json.RawMessage
		if json.Unmarshal(e, &f) != nil || f == nil {
			return nil, false
		}
		var h honeypotDTO
		if json.Unmarshal(f["ip_address"], &h.IPAddress) != nil {
			return nil, false
		}
		if _, err := netip.ParseAddr(strings.TrimSpace(h.IPAddress)); err != nil {
			return nil, false
		}
		// The network id is informational. A firmware that changes its type,
		// or any other field Tessera does not use, must not freeze the
		// exclusions, so an unreadable one is simply left empty.
		_ = json.Unmarshal(f["network_id"], &h.NetworkID)
		list = append(list, h)
	}
	return &list, true
}

// boolField reads a JSON bool; anything else, or nothing, is nil.
func boolField(raw json.RawMessage) *bool {
	var b bool
	if raw == nil || json.Unmarshal(raw, &b) != nil {
		return nil
	}
	return &b
}

// Section keys of rest/setting that carry the honeypot (see settingSectionDTO).
const (
	sectionIPS         = "ips"          // honeypot[] and honeypot_enabled, older network applications
	sectionDeviceGuard = "device_guard" // decoys[] and enabled, newer network applications
)

// parseHoneypots extracts the honeypot entries from the rest/setting sections,
// in either shape; a response carrying both is read as the union of the two.
// Every entry with a parsable address is returned whether or not the feature
// is enabled: a disabled honeypot is an address nothing answers on, so
// excluding it costs nothing, while not excluding an enabled one costs a
// security detection.
func parseHoneypots(sections []settingSectionDTO) ([]Honeypot, bool) {
	var out []Honeypot
	found := false
	at := map[netip.Addr]int{} // index in out, so an address in both shapes is listed once
	for _, s := range sections {
		if s.Malformed {
			// A list that is there but cannot be read is no answer at all:
			// keep every last-known exclusion rather than lift some.
			return nil, false
		}
		// Only an explicit list counts as an answer. A section without its
		// list key, or with null, says nothing about honeypots, and reading
		// it as "none" would lift every controller exclusion.
		var list *[]honeypotDTO
		var flag *bool
		switch s.Key {
		case sectionIPS:
			list, flag = s.Honeypot, s.HoneypotEnabled
		case sectionDeviceGuard:
			list, flag = s.Decoys, s.Enabled
		}
		if list == nil {
			continue
		}
		found = true
		enabled := flag == nil || *flag
		for _, h := range *list {
			a, err := netip.ParseAddr(strings.TrimSpace(h.IPAddress))
			if err != nil {
				continue
			}
			// A zone (fe80::1%eth0) names an interface on the controller,
			// not part of the address Tessera sees on the wire.
			a = a.Unmap().WithZone("")
			if i, ok := at[a]; ok {
				// Declared by both shapes: shown if either says it is on.
				out[i].Enabled = out[i].Enabled || enabled
				continue
			}
			at[a] = len(out)
			out = append(out, Honeypot{Addr: a, NetworkID: h.NetworkID, Enabled: enabled})
		}
	}
	return out, found
}

// mapHoneypots shows each enabled honeypot as a host of class decoy. The
// honeypot is not a client, so nothing else would ever describe it, and an
// operator looking at the network should see that the address is taken and by
// what.
func mapHoneypots(hps []Honeypot) []emit {
	var out []emit
	for _, h := range hps {
		if !h.Enabled {
			continue
		}
		st := observation.SubjectIPv4
		if h.Addr.Is6() {
			st = observation.SubjectIPv6
		}
		ip := h.Addr.String()
		out = append(out,
			emit{st, ip, observation.AttrDeviceClass, deviceclass.Decoy, confDecoyClass},
			emit{st, ip, observation.AttrModel, decoyModel, confDecoyModel},
		)
	}
	return out
}
