package unifi

import (
	"context"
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
// false when the response carried no "ips" section at all (an older network
// application, or an account that cannot see it); the caller then keeps what
// it had rather than reading the absence as "no honeypots".
func (c *Client) fetchHoneypots(ctx context.Context) (hps []Honeypot, found bool, err error) {
	body, err := c.get(ctx, c.siteAPI("/rest/setting"))
	if err != nil {
		return nil, false, err
	}
	var sections []settingIPSDTO
	if err := decodeData(body, &sections); err != nil {
		return nil, false, err
	}
	hps, found = parseHoneypots(sections)
	return hps, found, nil
}

// parseHoneypots extracts the honeypot entries from the rest/setting sections.
// Every entry with a parsable address is returned whether or not the feature
// is enabled: a disabled honeypot is an address nothing answers on, so
// excluding it costs nothing, while not excluding an enabled one costs a
// security detection.
func parseHoneypots(sections []settingIPSDTO) ([]Honeypot, bool) {
	var out []Honeypot
	found := false
	seen := map[netip.Addr]bool{}
	for _, s := range sections {
		// Only an explicit list counts as an answer. An ips section without
		// the honeypot key, or with null, says nothing about honeypots, and
		// reading it as "none" would lift every controller exclusion.
		if s.Key != "ips" || s.Honeypot == nil {
			continue
		}
		found = true
		enabled := s.HoneypotEnabled == nil || *s.HoneypotEnabled
		for _, h := range *s.Honeypot {
			a, err := netip.ParseAddr(strings.TrimSpace(h.IPAddress))
			if err != nil {
				continue
			}
			a = a.Unmap()
			if seen[a] {
				continue
			}
			seen[a] = true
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
