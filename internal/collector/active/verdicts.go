package active

// Evidence is what a prober verdict (a device class, OS, version or model)
// rests on.
type Evidence string

const (
	// EvidencePort: a port accepted a connection, and that is all. Never
	// enough for a confident verdict (2.0 E3): a decoy opens ports precisely
	// to look like the services behind them.
	EvidencePort Evidence = "open port"
	// EvidenceBanner: the service named itself in bytes it sent.
	EvidenceBanner Evidence = "banner"
	// EvidenceTitle: a page or stream title the device served.
	EvidenceTitle Evidence = "title"
	// EvidenceCertificate: a certificate the device presented.
	EvidenceCertificate Evidence = "certificate"
	// EvidenceProtocol: the device answered a protocol exchange with a
	// statement of what it is (an NTLM challenge, AirPlay /info, a Proxmox
	// login page, ESPHome /events, SNMP sysDescr, mDNS records).
	EvidenceProtocol Evidence = "protocol answer"
)

// verdictRule is one registered way the prober states what a device is.
type verdictRule struct {
	confidence int
	evidence   Evidence
}

// verdictRules registers every confidence the prober attaches to a device
// class, OS, version or model, keyed by the expression the emit uses. The
// audit (TestProberVerdictAudit) checks two things: every such emit in this
// package uses a registered confidence, so a new rule must say what it rests
// on; and every rule that rests on an open port alone stays below
// observation.ConfidentBand.
var verdictRules = map[string]verdictRule{
	"confLockdownClass": {confLockdownClass, EvidencePort},
	"confLockdownOS":    {confLockdownOS, EvidencePort},

	"confNTLMOS":           {confNTLMOS, EvidenceProtocol},
	"confNTLMOSVersion":    {confNTLMOSVersion, EvidenceProtocol},
	"confPVEOS":            {confPVEOS, EvidenceProtocol},
	"confPVEVersion":       {confPVEVersion, EvidenceProtocol},
	"confPVEClass":         {confPVEClass, EvidenceProtocol},
	"confESPHomeOS":        {confESPHomeOS, EvidenceProtocol},
	"confESPHomeClass":     {confESPHomeClass, EvidenceProtocol},
	"confESPHomeGeneric":   {confESPHomeGeneric, EvidenceProtocol},
	"confMediaClass":       {confMediaClass, EvidenceProtocol},
	"confMediaModel":       {confMediaModel, EvidenceProtocol},
	"confMediaOS":          {confMediaOS, EvidenceProtocol},
	"confMediaOSVersion":   {confMediaOSVersion, EvidenceProtocol},
	"confMDNSClass":        {confMDNSClass, EvidenceProtocol},
	"confMDNSOS":           {confMDNSOS, EvidenceProtocol},
	"confMDNSModel":        {confMDNSModel, EvidenceProtocol},
	"confMDNSModelGeneric": {confMDNSModelGeneric, EvidenceProtocol},
	"confSNMPDescr":        {confSNMPDescr, EvidenceProtocol},

	// The SSH distribution reader sets these per banner (sshbanner.go); the
	// highest it uses is registered.
	"d.nameConf":    {max(confSSHWindows, confSSHDistro), EvidenceBanner},
	"d.versionConf": {confSSHReleaseStated, EvidenceBanner},
}
