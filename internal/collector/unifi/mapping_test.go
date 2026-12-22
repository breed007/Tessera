package unifi

import (
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/devicelist"
	"github.com/breed007/Tessera/internal/observation"
)

// fixtures are trimmed but real-shaped private-API envelopes.
const clientsJSON = `{"meta":{"rc":"ok"},"data":[
  {"mac":"b8:27:eb:11:22:33","ip":"10.0.10.20","hostname":"pihole","oui":"Raspberry Pi","sw_mac":"f0:9f:c2:aa:bb:cc","sw_port":5,"vlan":10},
  {"mac":"aa:bb:cc:dd:ee:ff","name":"iPhone"},
  {"mac":"","ip":"10.0.10.99"}
]}`

const devicesJSON = `{"meta":{"rc":"ok"},"data":[
  {"mac":"f0:9f:c2:aa:bb:cc","ip":"10.0.10.2","name":"office-sw","type":"usw","model":"USW-24-PoE","version":"7.0.50"}
]}`

const networksJSON = `{"meta":{"rc":"ok"},"data":[
  {"name":"IoT","purpose":"corporate","ip_subnet":"10.0.10.1/24","vlan_enabled":true,"vlan":"10"},
  {"name":"Internet","purpose":"wan","ip_subnet":"203.0.113.2/30"}
]}`

func findEmit(es []emit, attr observation.Attribute, subject string) *emit {
	for i := range es {
		if es[i].attr == attr && es[i].subject == subject {
			return &es[i]
		}
	}
	return nil
}

func TestMapClients(t *testing.T) {
	var clients []clientDTO
	if err := decodeData([]byte(clientsJSON), &clients); err != nil {
		t.Fatal(err)
	}
	es := mapClients(clients)

	// MAC↔IP binding for the Pi.
	if e := findEmit(es, observation.AttrIPBinding, "b8:27:eb:11:22:33"); e == nil || e.value != "10.0.10.20" {
		t.Errorf("missing/incorrect ip_binding: %+v", e)
	}
	// switch port↔MAC → topology, encoded "<switch-mac>/<port>".
	if e := findEmit(es, observation.AttrSwitchPort, "b8:27:eb:11:22:33"); e == nil || e.value != "f0:9f:c2:aa:bb:cc/5" {
		t.Errorf("missing/incorrect switch_port: %+v", e)
	}
	// VLAN parsed even though it arrived as a string in networkconf-style data.
	if e := findEmit(es, observation.AttrVLANMembership, "b8:27:eb:11:22:33"); e == nil || e.value != "10" {
		t.Errorf("missing/incorrect vlan_membership: %+v", e)
	}
	// Client with name only → hostname, no binding.
	if e := findEmit(es, observation.AttrHostname, "aa:bb:cc:dd:ee:ff"); e == nil || e.value != "iPhone" {
		t.Errorf("missing/incorrect hostname: %+v", e)
	}
	// Client with empty MAC is skipped entirely.
	for _, e := range es {
		if e.subject == "" {
			t.Errorf("empty-MAC client should be skipped, got %+v", e)
		}
	}
}

func TestMapClientsDHCP(t *testing.T) {
	es := mapClients([]clientDTO{
		{MAC: "aa:aa:aa:aa:aa:aa", IP: "10.0.0.5"},                                        // dynamic
		{MAC: "bb:bb:bb:bb:bb:bb", IP: "10.0.0.6", UseFixedIP: true, FixedIP: "10.0.0.6"}, // reserved
	})
	if e := findEmit(es, observation.AttrDHCPLease, "10.0.0.5"); e == nil || e.value != "dynamic" {
		t.Errorf("dynamic lease emit = %+v, want dynamic", e)
	}
	if e := findEmit(es, observation.AttrDHCPLease, "10.0.0.6"); e == nil || e.value != "reserved" {
		t.Errorf("reserved lease emit = %+v, want reserved", e)
	}
}

const fingerprintClientsJSON = `{"meta":{"rc":"ok"},"data":[
  {"mac":"00:00:5e:00:53:14","ip":"192.0.2.121","name":"Den screen","dev_id":14,"device_name":"Example Streaming TV Box"},
  {"mac":"00:00:5e:00:53:15","ip":"192.0.2.50","dev_id":4,"dev_id_override":"7","device_name":"Example iPhone Mini"},
  {"mac":"00:00:5e:00:53:16","ip":"192.0.2.51","dev_id":9}
]}`

// A client's model is the controller's own fingerprint name (device_name);
// a bare dev_id names nothing, since Tessera ships no fingerprint database.
func TestMapClientsFingerprint(t *testing.T) {
	var clients []clientDTO
	if err := decodeData([]byte(fingerprintClientsJSON), &clients); err != nil {
		t.Fatal(err)
	}
	es := mapClients(clients)
	if e := findEmit(es, observation.AttrModel, "00:00:5e:00:53:14"); e == nil || e.value != "Example Streaming TV Box" {
		t.Errorf("fingerprint model wrong: %+v", e)
	}
	if e := findEmit(es, observation.AttrModel, "00:00:5e:00:53:15"); e == nil || e.value != "Example iPhone Mini" {
		t.Errorf("fingerprint model wrong: %+v", e)
	}
	if e := findEmit(es, observation.AttrOSGuess, "00:00:5e:00:53:15"); e == nil || e.value != "iOS" {
		t.Errorf("os_guess from the fingerprint name wrong: %+v", e)
	}
	if e := findEmit(es, observation.AttrModel, "00:00:5e:00:53:16"); e != nil {
		t.Errorf("a dev_id without a device_name should not emit a model: %+v", e)
	}
}

func TestMapDevices(t *testing.T) {
	var devices []deviceDTO
	if err := decodeData([]byte(devicesJSON), &devices); err != nil {
		t.Fatal(err)
	}
	es := mapDevices(devices)
	// device_class is the coarse class; the specific product name is the model.
	if e := findEmit(es, observation.AttrDeviceClass, "f0:9f:c2:aa:bb:cc"); e == nil || e.value != "UniFi Switch" {
		t.Errorf("device_class wrong: %+v", e)
	}
	if e := findEmit(es, observation.AttrHostname, "f0:9f:c2:aa:bb:cc"); e == nil || e.value != "office-sw" {
		t.Errorf("device hostname wrong: %+v", e)
	}
	if e := findEmit(es, observation.AttrFirmware, "f0:9f:c2:aa:bb:cc"); e == nil || e.value != "7.0.50" {
		t.Errorf("firmware wrong: %+v", e)
	}
}

// Invented model codes and names; the list below is synthetic.
const modelDevicesJSON = `{"meta":{"rc":"ok"},"data":[
  {"mac":"00:00:5e:00:53:01","ip":"192.0.2.3","name":"ap","type":"uap","model":"EXAP1","shortname":"EX-AP-1","sysid":40961},
  {"mac":"00:00:5e:00:53:02","ip":"192.0.2.1","name":"gw","type":"udm","model":"ZZGW","shortname":"EX-GW-PRO"},
  {"mac":"00:00:5e:00:53:03","ip":"192.0.2.4","name":"mystery","type":"usw","model":"ZZ-UNKNOWN-99"},
  {"mac":"00:00:5e:00:53:04","ip":"192.0.2.5","name":"sw","type":"usw","model":"ZZSW","sysid":40962,
   "port_table":[{"port_idx":1},{"port_idx":2},{"port_idx":3},{"port_idx":4},{"port_idx":5}]}
]}`

// A synthetic device list in the shape of Ubiquiti's: the controller's code
// is unifi.network.model, not the sku.
const syntheticList = `{"devices":[
  {"sku":"EX-AP-1","shortnames":["EXAP1"],"sysid":"0xa001","product":{"name":"Example Access Point One"},
   "unifi":{"network":{"model":"EXAP1","numberOfPorts":1}}},
  {"sku":"EX-SW-8","shortnames":["EXSW8"],"sysids":["0xa002"],"product":{"name":"Example Switch 8"},
   "unifi":{"network":{"model":"ZXSW8","numberOfPorts":8}}}
]}`

func useList(t *testing.T, body string) {
	t.Helper()
	l, err := devicelist.Parse(strings.NewReader(body), devicelist.MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	devicelist.Use(l)
	t.Cleanup(func() { devicelist.Use(nil) })
}

// With the download off (the default), gear is named from the controller:
// its shortname, else its model code. The coarse class comes from the type.
func TestMapDevicesModelWithoutTheList(t *testing.T) {
	devicelist.Use(nil)
	var devices []deviceDTO
	if err := decodeData([]byte(modelDevicesJSON), &devices); err != nil {
		t.Fatal(err)
	}
	es := mapDevices(devices)
	for mac, want := range map[string]string{
		"00:00:5e:00:53:01": "EX-AP-1", "00:00:5e:00:53:02": "EX-GW-PRO", "00:00:5e:00:53:03": "ZZ-UNKNOWN-99", "00:00:5e:00:53:04": "ZZSW",
	} {
		if e := findEmit(es, observation.AttrModel, mac); e == nil || e.value != want {
			t.Errorf("%s model = %+v, want %q", mac, e, want)
		}
	}
	if e := findEmit(es, observation.AttrDeviceClass, "00:00:5e:00:53:01"); e == nil || e.value != "UniFi Access Point" {
		t.Errorf("AP class wrong: %+v", e)
	}
}

// With the download on, the list names gear by model code or sysid, and the
// controller's model_display still wins.
func TestMapDevicesModelWithTheList(t *testing.T) {
	useList(t, syntheticList)
	const j = `{"data":[
	  {"mac":"00:00:5e:00:53:09","type":"usw","model":"EXSW8","model_display":"Example Display Name"}]}`
	var devices, shown []deviceDTO
	if err := decodeData([]byte(modelDevicesJSON), &devices); err != nil {
		t.Fatal(err)
	}
	if err := decodeData([]byte(j), &shown); err != nil {
		t.Fatal(err)
	}
	es := mapDevices(append(devices, shown...))
	for mac, want := range map[string]string{
		"00:00:5e:00:53:01": "Example Access Point One", // by model code
		"00:00:5e:00:53:04": "Example Switch 8",         // by sysid
		"00:00:5e:00:53:03": "ZZ-UNKNOWN-99",            // not in the list
		"00:00:5e:00:53:09": "Example Display Name",     // model_display wins
	} {
		if e := findEmit(es, observation.AttrModel, mac); e == nil || e.value != want {
			t.Errorf("%s model = %+v, want %q", mac, e, want)
		}
	}
}

// The controller's port table gives the port count, by MAC, and outranks the
// list; the list's count by model name covers gear without one; with neither
// the count is unknown, and the patch panel draws only the ports in use.
func TestPortCount(t *testing.T) {
	devicelist.Use(nil)
	var devices []deviceDTO
	if err := decodeData([]byte(modelDevicesJSON), &devices); err != nil {
		t.Fatal(err)
	}
	mapDevices(devices)
	if n, from, ok := PortCount([]string{"00:00:5E:00:53:04"}, "ZZSW"); !ok || n != 5 || from != PortsFromController {
		t.Errorf("controller count = %d,%q,%v; want 5 from the controller", n, from, ok)
	}
	if _, _, ok := PortCount([]string{"00:00:5e:00:53:03"}, "Example Switch 8"); ok {
		t.Error("a count was found with no port table and no list")
	}
	useList(t, syntheticList)
	if n, from, ok := PortCount([]string{"00:00:5e:00:53:03"}, "Example Switch 8"); !ok || n != 8 || from != PortsFromDeviceList {
		t.Errorf("list count = %d,%q,%v; want 8 from the device list", n, from, ok)
	}
	if n, from, _ := PortCount([]string{"00:00:5e:00:53:04"}, "Example Switch 8"); n != 5 || from != PortsFromController {
		t.Errorf("the list outranked the controller: %d from %q", n, from)
	}
}

func TestMapNetworks(t *testing.T) {
	var networks []networkDTO
	if err := decodeData([]byte(networksJSON), &networks); err != nil {
		t.Fatal(err)
	}
	es := mapNetworks(networks)

	// WAN is skipped; only the corporate network yields a subnet_hint.
	if len(es) != 1 {
		t.Fatalf("expected 1 subnet_hint (WAN skipped), got %d: %+v", len(es), es)
	}
	e := es[0]
	if e.attr != observation.AttrSubnetHint {
		t.Fatalf("expected subnet_hint, got %s", e.attr)
	}
	// Subject is the NETWORK address (not the gateway).
	if e.subject != "10.0.10.0" {
		t.Errorf("subnet_hint subject = %q, want 10.0.10.0", e.subject)
	}
	hint, err := observation.ParseSubnetHint(e.value)
	if err != nil {
		t.Fatal(err)
	}
	if hint.CIDR != "10.0.10.0/24" {
		t.Errorf("cidr = %q, want 10.0.10.0/24", hint.CIDR)
	}
	if hint.Gateway != "10.0.10.1" {
		t.Errorf("gateway = %q, want 10.0.10.1", hint.Gateway)
	}
	if hint.VLAN == nil || *hint.VLAN != 10 {
		t.Errorf("vlan = %v, want 10", hint.VLAN)
	}
}

// A port table with a gap or an index past its length counts up to the
// highest port_idx.
func TestPortTableCountUsesTheHighestIndex(t *testing.T) {
	var devices []deviceDTO
	body := `{"data":[{"mac":"00:00:5e:00:53:21","type":"usw","model":"ZZ",
	  "port_table":[{"port_idx":1},{"port_idx":2},{"port_idx":10}]}]}`
	if err := decodeData([]byte(body), &devices); err != nil {
		t.Fatal(err)
	}
	mapDevices(devices)
	if n, _, ok := PortCount([]string{"00:00:5e:00:53:21"}, "ZZ"); !ok || n != 10 {
		t.Errorf("count = %d,%v; want 10", n, ok)
	}
}
