// Package deviceclass is Tessera's controlled vocabulary for what a device IS.
//
// WHY THIS EXISTS. device_class was free text emitted independently by every
// collector, and it forked exactly as you would expect: NAS and nas, server and
// Server, "media server" and "MediaServer" and "media / TV device", "switch" and
// "UniFi Switch". Grouping, filtering, icons and per-class reporting all key on
// this field, so every synonym silently split a bucket in two.
//
// GRANULARITY: FEW CLASSES, MODELS CARRY SPECIFICITY.
//
// A Raspberry Pi is a `computer` whose MODEL says Raspberry Pi — not a class of
// its own. Three reasons, and contributors will need all three:
//
//   - The class is for grouping; the model is for specificity. "Show me every
//     computer" is worth answering. "Show me every single-board computer" is a
//     model filter, and does not justify splitting the axis everything else
//     groups on.
//   - Classes are a shared namespace, models are not. Every new class costs
//     coordination across every collector and icon mapping. A model is just a
//     string a device reported about itself.
//   - A wrong class is worse than a vague one. Misfiling between two
//     near-identical classes is a defect; calling a Pi a `computer` is merely
//     less specific, and the model still says what it is.
//
// THE BAR FOR A NEW CLASS: it must change what an operator would DO with the
// device, not merely what it is. `printer` and `camera` clear it — you treat
// them differently. `smart light` does not; it is an `IoT device` whose model
// says smart light.
package deviceclass

import "strings"

// The vocabulary. Adding to this list is a deliberate act — see the bar above.
const (
	// Network infrastructure.
	RouterGateway = "router / gateway"
	Switch        = "switch"
	AccessPoint   = "access point"
	Firewall      = "firewall"
	NetworkGear   = "network gear" // infrastructure of an unresolved kind

	// General-purpose compute.
	Computer       = "computer" // desktop, laptop, single-board computer
	Server         = "server"
	VirtualMachine = "virtual machine"
	Container      = "container"
	NAS            = "NAS"

	// Peripherals.
	Printer = "printer"
	Camera  = "camera"

	// Media.
	MediaDevice  = "media / TV device"
	Speaker      = "speaker"
	SmartDisplay = "smart display"

	// Personal devices. Phone and tablet are one class on purpose: an operator
	// treats them identically, and the model already says which it is.
	MobileDevice = "mobile device"
	Wearable     = "wearable"

	// Everything else that is a device rather than a computer.
	IoTDevice  = "IoT device"
	VoIPDevice = "VoIP device"

	// Decoy is an address that exists to be touched by nothing legitimate: a
	// gateway honeypot. It clears the bar on the operator's response alone,
	// which is unlike any other class: never probe it, and treat any device
	// that talks to it as suspect. Filing it as a server or IoT device because
	// of the ports it answers on would invite exactly the traffic it exists to
	// catch.
	Decoy = "decoy"
)

// canonical is the complete vocabulary.
var canonical = map[string]bool{
	RouterGateway: true, Switch: true, AccessPoint: true, Firewall: true, NetworkGear: true,
	Computer: true, Server: true, VirtualMachine: true, Container: true, NAS: true,
	Printer: true, Camera: true,
	MediaDevice: true, Speaker: true, SmartDisplay: true,
	MobileDevice: true, Wearable: true,
	IoTDevice: true, VoIPDevice: true,
	Decoy: true,
}

// aliases maps a lower-cased variant to its canonical form.
//
// Three kinds of entry, and it is worth knowing which is which:
//
//   - Collisions this vocabulary exists to fix (nas, Server, MediaServer).
//   - The granularity decision applied (single-board computer → computer,
//     thermostat → IoT device).
//   - Vendor-prefixed generics, where the vendor belongs in the model
//     (UniFi Switch → switch).
var aliases = map[string]string{
	// Case and spelling collisions.
	"nas": NAS, "network attached storage": NAS,
	"mediaserver": Server, "media server": Server,
	"virtual machine": VirtualMachine, "vm": VirtualMachine,
	"container": Container, "lxc": Container,

	// Granularity: specificity belongs in the model.
	"single-board computer": Computer, "single board computer": Computer, "sbc": Computer,
	"workstation": Computer, "desktop": Computer, "laptop": Computer, "pc": Computer,
	"thermostat":             IoTDevice,
	"smart light":            IoTDevice,
	"light":                  IoTDevice,
	"smart plug / switch":    IoTDevice, // note: NOT a network switch
	"smart plug":             IoTDevice,
	"garage door controller": IoTDevice,
	"sensor":                 IoTDevice,
	"smart speaker":          Speaker,
	"audioaccessory":         Speaker,
	"smartwatch":             Wearable,
	"watch":                  Wearable,
	"apple mobile device":    MobileDevice,
	"mobile phone":           MobileDevice,
	"phone":                  MobileDevice,
	"tablet":                 MobileDevice,
	"smartphone":             MobileDevice,

	// Vendor-prefixed generics — the vendor goes in the model.
	"unifi switch": Switch, "unifi access point": AccessPoint,
	"unifi gateway": RouterGateway, "unifi device": NetworkGear,

	// Common phrasings.
	"gateway": RouterGateway, "router": RouterGateway,
	"ap": AccessPoint, "wireless access point": AccessPoint,
	"tv": MediaDevice, "smart tv": MediaDevice, "streaming device": MediaDevice,
	"media / tv device": MediaDevice,
	"ip camera":         Camera, "nvr": Camera,
	"voip phone": VoIPDevice, "voip device": VoIPDevice,
	"honeypot": Decoy,

	// Dropped: a statement about TCP behavior, not about what a device IS.
	// Mapping it to nothing is more honest than inventing a class from silence.
	"firewalled / embedded device": "",
}

// fuzzy maps a substring to a class, for strings Tessera did not author —
// third-party taxonomies phrase things their own way. Order matters: the first
// match wins, so the more specific needles come first.
var fuzzy = []struct {
	needle string
	class  string
}{
	// Home-automation "switches" and "phones" must be caught BEFORE the
	// infrastructure and mobile needles below, or a Z-Wave wall switch files
	// as network gear and a desk phone as somebody's mobile. Verified against
	// third-party phrasings: "Smart Switch", "Dimmer Switch", "Wall Switch",
	// "light switch", "Smart Plug/Switch", "Cisco VoIP Phone", "VoIP Phone/ATA".
	{"smart switch", IoTDevice}, {"wall switch", IoTDevice}, {"light switch", IoTDevice},
	{"dimmer", IoTDevice}, {"plug", IoTDevice}, {"relay", IoTDevice},
	{"voip", VoIPDevice}, {"sip phone", VoIPDevice}, {"ip phone", VoIPDevice},
	{"desk phone", VoIPDevice}, {"/ata", VoIPDevice},

	{"access point", AccessPoint},
	{"router", RouterGateway}, {"gateway", RouterGateway},
	{"firewall", Firewall},
	{"switch", Switch},
	{"printer", Printer}, {"scanner", Printer},
	{"camera", Camera}, {"doorbell", Camera},
	{"speaker", Speaker},
	{"television", MediaDevice}, {" tv", MediaDevice}, {"streaming", MediaDevice},
	{"watch", Wearable},
	{"phone", MobileDevice}, {"tablet", MobileDevice},
	{"server", Server},
	{"laptop", Computer}, {"desktop", Computer}, {"computer", Computer},
	{"thermostat", IoTDevice}, {"sensor", IoTDevice}, {"bulb", IoTDevice},
	{"lock", IoTDevice},
}

// Normalize maps any device-class string to the vocabulary.
//
// An unrecognized value is returned UNCHANGED rather than dropped. Third-party
// enrichment can produce classes Tessera has never seen, and a slightly
// off-vocabulary class is more useful to an operator than no class at all —
// losing a real answer to enforce tidiness would be the wrong trade. Our own
// collectors are held to the vocabulary by test instead.
func Normalize(s string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return ""
	}
	if canonical[t] {
		return t
	}
	lower := strings.ToLower(t)
	if c, ok := aliases[lower]; ok {
		return c // may be "" — a deliberate drop
	}
	// Case-only difference from a canonical value.
	for c := range canonical {
		if strings.EqualFold(c, t) {
			return c
		}
	}
	for _, f := range fuzzy {
		if strings.Contains(lower, f.needle) {
			return f.class
		}
	}
	return t
}

// IsCanonical reports whether s is exactly a vocabulary member.
func IsCanonical(s string) bool { return canonical[s] }

// All returns the vocabulary, for validation and for the UI's filter list.
func All() []string {
	out := make([]string, 0, len(canonical))
	for c := range canonical {
		out = append(out, c)
	}
	return out
}
