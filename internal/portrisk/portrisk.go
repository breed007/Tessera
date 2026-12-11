// Package portrisk classifies a reachable TCP/UDP port into a security-review
// finding (plaintext, remote-access, exposed database, file sharing, …). It's
// pure and dependency-free so both the Security page (api) and the alert engine
// can share one source of truth. These are services worth confirming are
// intentional on a LAN — not confirmed vulnerabilities.
package portrisk

// Risk describes why a reachable port is worth a look.
type Risk struct {
	Severity string // high | medium | low
	Category string
	Title    string
	Why      string
}

// decoyClass is deviceclass.Decoy, written out to keep this package free of
// dependencies; TestDecoyClassMatchesTheVocabulary checks the two agree.
const decoyClass = "decoy"

// Reviewable reports whether a host's open ports are reviewed at all. A
// decoy's are not (2.0 B1): its ports are bait, chosen to look like services,
// and a finding about them asks the operator to close a port on a device
// whose whole purpose is to have it open. That holds for a declared decoy
// (its device class) and for one the decoy heuristic suspects, whose
// suggestion the operator can decline to bring the findings back.
func Reviewable(deviceClass string, suspectedDecoy bool) bool {
	return deviceClass != decoyClass && !suspectedDecoy
}

// Classify returns the risk for a port, or ok=false if it isn't notable
// (SSH/HTTPS/DNS and other normal services aren't flagged, to limit noise).
func Classify(port int) (Risk, bool) {
	if r, ok := table[port]; ok {
		return r, true
	}
	switch {
	case port >= 5900 && port <= 5905:
		return Risk{"high", "remote-access", "VNC exposed", "VNC remote desktop — often weak or no authentication"}, true
	case port >= 512 && port <= 514:
		return Risk{"medium", "legacy", "r-services exposed", "rexec/rlogin/rsh — legacy, plaintext"}, true
	}
	return Risk{}, false
}

var table = map[int]Risk{
	23:    {"high", "plaintext", "Telnet exposed", "Telnet — credentials and data sent in clear text"},
	21:    {"high", "plaintext", "FTP exposed", "FTP — credentials and data sent in clear text"},
	2375:  {"high", "admin", "Docker API (unencrypted)", "Unauthenticated remote control of the Docker daemon"},
	6379:  {"high", "database", "Redis exposed", "Redis — frequently reachable without authentication"},
	27017: {"high", "database", "MongoDB exposed", "MongoDB — frequently reachable without authentication"},
	9200:  {"high", "database", "Elasticsearch exposed", "Elasticsearch — frequently reachable without authentication"},
	11211: {"high", "database", "Memcached exposed", "Memcached — no authentication; UDP amplification risk"},
	445:   {"high", "file-sharing", "SMB exposed", "SMB file sharing — common lateral-movement target"},
	2049:  {"high", "file-sharing", "NFS exposed", "NFS export — often host-trust only, no user auth"},
	3389:  {"high", "remote-access", "RDP exposed", "Remote Desktop — frequent brute-force / exploit target"},
	5984:  {"high", "database", "CouchDB exposed", "CouchDB — ships with an open 'admin party' by default"},
	2379:  {"high", "database", "etcd exposed", "etcd cluster store — frequently unauthenticated; holds secrets"},
	10250: {"high", "orchestration", "Kubelet API exposed", "Kubelet — anonymous auth can mean node-level RCE"},

	139:   {"medium", "file-sharing", "NetBIOS exposed", "Legacy Windows file/printer sharing"},
	548:   {"medium", "file-sharing", "AFP exposed", "Apple Filing Protocol — legacy file sharing"},
	111:   {"medium", "file-sharing", "rpcbind exposed", "Portmapper — enumerates NFS/RPC; UDP amplification risk"},
	161:   {"medium", "management", "SNMP exposed", "SNMP — often left on a default community string"},
	1900:  {"medium", "management", "UPnP/SSDP exposed", "UPnP control — device control + UDP amplification risk"},
	10000: {"medium", "admin", "Webmin exposed", "Webmin server-administration UI reachable"},
	3306:  {"medium", "database", "MySQL exposed", "MySQL/MariaDB reachable on the network"},
	5432:  {"medium", "database", "PostgreSQL exposed", "PostgreSQL reachable on the network"},
	1433:  {"medium", "database", "MSSQL exposed", "Microsoft SQL Server reachable on the network"},
	1521:  {"medium", "database", "Oracle DB exposed", "Oracle database reachable on the network"},
	8086:  {"medium", "database", "InfluxDB exposed", "InfluxDB time-series database reachable"},
	25:    {"medium", "mail", "SMTP exposed", "SMTP — verify this is not an open relay"},
	110:   {"medium", "mail", "POP3 exposed", "POP3 — mailbox access, credentials in clear text"},
	143:   {"medium", "mail", "IMAP exposed", "IMAP — mailbox access, credentials in clear text"},
	389:   {"medium", "directory", "LDAP exposed", "LDAP directory service (cleartext)"},
	873:   {"medium", "file-sharing", "rsync exposed", "rsync daemon reachable on the network"},
	69:    {"medium", "plaintext", "TFTP exposed", "TFTP — no authentication, plaintext file transfer"},
	2376:  {"medium", "admin", "Docker API (TLS)", "Docker daemon API reachable on the network"},
	5601:  {"medium", "admin", "Kibana exposed", "Kibana admin interface reachable"},
	5985:  {"medium", "remote-access", "WinRM exposed", "Windows Remote Management — remote command execution"},
	9100:  {"medium", "printing", "Raw printing (JetDirect)", "Port 9100 raw print — often unauthenticated, abusable"},
	1883:  {"medium", "iot", "MQTT exposed", "MQTT broker — frequently runs with no authentication"},
	5060:  {"medium", "voip", "SIP exposed", "SIP/VoIP — toll-fraud and enumeration target"},
	6443:  {"medium", "orchestration", "Kubernetes API exposed", "kube-apiserver reachable — cluster control plane"},
	8500:  {"medium", "orchestration", "Consul exposed", "Consul HTTP API — service catalog/KV, often unauthenticated"},
	9092:  {"medium", "messaging", "Kafka exposed", "Kafka broker reachable on the network"},
	15672: {"medium", "messaging", "RabbitMQ admin exposed", "RabbitMQ management UI reachable"},

	80:   {"low", "plaintext", "Plaintext HTTP", "HTTP — unencrypted web/admin interface"},
	8080: {"low", "plaintext", "Plaintext HTTP", "HTTP-alt — unencrypted web/admin interface"},
	8006: {"low", "admin", "Proxmox admin", "Proxmox VE web admin reachable"},
	631:  {"low", "printing", "Printer admin", "IPP/printer administration reachable"},
}
