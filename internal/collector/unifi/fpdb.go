package unifi

import (
	"strings"
	"sync"

	"github.com/breed007/Tessera/internal/devicelist"
)

// Tessera bundles no Ubiquiti data (2.0 R1). Names and port counts for UniFi
// gear and clients come from two places:
//
//   - The controller itself, always: a device's model_display, shortname and
//     model code; its port_table, which lists every physical port; and a
//     client's device_name, the controller's own fingerprint result.
//   - Ubiquiti's public device list, only when the operator opts in
//     (unifi.device_list; see internal/devicelist): product names by model
//     code, shortname or sysid, and port counts by product.
//
// Measured on the QA controller (read-only, structure only, 2026-12-21):
// stat/device carries model, shortname (a code, no spaces) and sysid on every
// device and port_table on the port-bearing ones, where its length always
// equals the highest port_idx; model_display was absent. stat/sta carries
// device_name only beside a dev_id, never equal to the client's name or
// hostname, and always a phrase: the fingerprint's product name. The numeric
// dev_id alone names nothing without Ubiquiti's fingerprint database, which
// Tessera does not ship and the device list does not contain.

// deviceModel names a UniFi device: the controller's display name, then the
// opted-in device list, then the controller's shortname, then its model code.
// The last two are codes, not names, but they say what the gear is and keep
// a gap visible.
func deviceModel(d deviceDTO) string {
	if disp := strings.TrimSpace(d.ModelDisplay); disp != "" {
		return disp
	}
	if e, ok := devicelist.Active().Lookup(d.Model, d.Shortname, d.SysID.Val); ok {
		return e.Name
	}
	if sn := strings.TrimSpace(d.Shortname); sn != "" {
		return sn
	}
	return strings.TrimSpace(d.Model)
}

// clientModel is the controller's fingerprint name for a client, when it
// gives one.
func clientModel(c clientDTO) (string, bool) {
	name := strings.TrimSpace(c.DeviceName)
	return name, name != ""
}

// Port counts the controller reported, by device MAC, from the latest poll.
var (
	portsMu         sync.RWMutex
	controllerPorts = map[string]int{}
)

// portTableCount is a device's port count from its port_table: the highest
// port_idx, or the number of entries if that is larger (measured equal on
// the QA controller; either alone could undercount a gap or a missing index).
func portTableCount(d deviceDTO) int {
	n := len(d.PortTable)
	for _, p := range d.PortTable {
		if p.PortIdx.Set && p.PortIdx.Val > n && p.PortIdx.Val <= 1024 {
			n = p.PortIdx.Val
		}
	}
	return n
}

// recordPorts remembers a device's port count from its port_table.
func recordPorts(mac string, n int) {
	if n <= 0 {
		return
	}
	portsMu.Lock()
	controllerPorts[strings.ToLower(strings.TrimSpace(mac))] = n
	portsMu.Unlock()
}

// Where a port count came from, for the patch-panel view.
const (
	PortsFromController = "controller"
	PortsFromDeviceList = "device_list"
)

// PortCount returns a switch's physical port count and where it came from:
// what the controller reported for any of the device's MACs, else the
// opted-in device list's count for its model name. ok is false when neither
// knows; the patch panel then draws only the ports in use.
func PortCount(macs []string, model string) (n int, from string, ok bool) {
	portsMu.RLock()
	for _, m := range macs {
		if n := controllerPorts[strings.ToLower(strings.TrimSpace(m))]; n > 0 {
			portsMu.RUnlock()
			return n, PortsFromController, true
		}
	}
	portsMu.RUnlock()
	if n, ok := devicelist.Active().Ports(model); ok {
		return n, PortsFromDeviceList, true
	}
	return 0, "", false
}

// osFromModel derives an OS from a resolved model name where the name makes it
// unambiguous. It is deliberately conservative — an empty return just means "let
// another signal decide". This is the only place we infer OS from the UniFi
// fingerprint, since UniFi's separate os_name id has no bundled table.
func osFromModel(model string) string {
	m := strings.ToLower(model)
	switch {
	case strings.Contains(m, "apple tv"):
		return "tvOS"
	case strings.Contains(m, "apple watch"):
		return "watchOS"
	case containsAnyStr(m, "iphone", "ipad", "ipod"):
		return "iOS"
	case containsAnyStr(m, "macbook", "imac", "mac mini", "mac pro", "mac studio"):
		return "macOS"
	case containsAnyStr(m, "galaxy", "pixel", "android", "oneplus", "xiaomi", "redmi"):
		return "Android"
	case strings.Contains(m, "windows"):
		return "Windows"
	case strings.Contains(m, "chromebook"):
		return "ChromeOS"
	default:
		return ""
	}
}

func containsAnyStr(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
