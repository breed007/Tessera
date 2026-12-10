package deviceclass

// Family is the mosaic's grouping of the vocabulary (docs/design-2.0.md §3,
// §4): seven glazes, because at tile size the eye holds about that many colors
// apart, plus the decoy, which is drawn differently from every device.
//
// The values are the interface's family keys (the f-* tile classes in
// internal/web/assets/components.css), not display text.
type Family string

const (
	FamilyInfra    Family = "infra"    // lapis: network infrastructure
	FamilyCompute  Family = "compute"  // verdigris: servers, VMs, containers, storage
	FamilyPersonal Family = "personal" // ochre: computers, phones, tablets, wearables
	FamilyMedia    Family = "media"    // porphyry: media, speakers, displays
	FamilyThings   Family = "things"   // olive: IoT and VoIP
	FamilyPeriph   Family = "periph"   // umber: printers and cameras
	FamilyUnknown  Family = "unknown"  // stone: not yet identified
	FamilyDecoy    Family = "decoy"    // a honeypot: not a device, drawn as a decoy
)

var families = map[string]Family{
	RouterGateway: FamilyInfra, Switch: FamilyInfra, AccessPoint: FamilyInfra,
	Firewall: FamilyInfra, NetworkGear: FamilyInfra,

	Server: FamilyCompute, VirtualMachine: FamilyCompute, Container: FamilyCompute, NAS: FamilyCompute,

	Computer: FamilyPersonal, MobileDevice: FamilyPersonal, Wearable: FamilyPersonal,

	MediaDevice: FamilyMedia, Speaker: FamilyMedia, SmartDisplay: FamilyMedia,

	IoTDevice: FamilyThings, VoIPDevice: FamilyThings,

	Printer: FamilyPeriph, Camera: FamilyPeriph,

	Decoy: FamilyDecoy,
}

// FamilyOf returns the family a device class belongs to. A class outside the
// vocabulary is normalized first; one that still matches nothing is
// "unknown", because a guess at tile size would read as a fact.
func FamilyOf(class string) Family {
	if f, ok := families[class]; ok {
		return f
	}
	if f, ok := families[Normalize(class)]; ok {
		return f
	}
	return FamilyUnknown
}
