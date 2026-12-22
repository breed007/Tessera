package unifi

import (
	"testing"
	"testing/fstest"

	"github.com/breed007/Tessera/internal/observation"
)

// needTable skips a test of a bundled table's contents when the table was
// removed from data/ (see data/README.md).
func needTable(t *testing.T, n int, file string) {
	t.Helper()
	if n == 0 {
		t.Skip("data/" + file + " is not bundled in this build")
	}
}

// withoutTables empties every bundled table for one test, as a build with
// the data files removed would have them.
func withoutTables(t *testing.T) {
	t.Helper()
	fd, um, up := fingerprintDevices, unifiModels, unifiPorts
	fingerprintDevices, unifiModels, unifiPorts = map[string]string{}, map[string]string{}, map[string]int{}
	t.Cleanup(func() { fingerprintDevices, unifiModels, unifiPorts = fd, um, up })
}

// A table file missing from data/ is an empty table, not an error, and a
// malformed one is empty too.
func TestMissingTableIsEmpty(t *testing.T) {
	fsys := fstest.MapFS{
		"data/README.md":   {Data: []byte("optional tables")},
		"data/broken.json": {Data: []byte("{not json")},
	}
	for _, name := range []string{"data/unifi_models.json", "data/broken.json"} {
		if m := loadTable[string](fsys, name); m == nil || len(m) != 0 {
			t.Errorf("%s: got %v, want an empty table", name, m)
		}
	}
	ok := fstest.MapFS{"data/unifi_ports.json": {Data: []byte(`{"USW Example 8": 8}`)}}
	if m := loadTable[int](ok, "data/unifi_ports.json"); m["USW Example 8"] != 8 {
		t.Errorf("a present table was not read: %v", m)
	}
}

// With every table removed the poller still maps what the controller says:
// gear keeps its coarse class and shows the controller's model code, a
// client's dev_id names nothing, and the port map knows no port counts.
func TestPollerWorksWithoutTables(t *testing.T) {
	withoutTables(t)
	var devices []deviceDTO
	if err := decodeData([]byte(modelDevicesJSON), &devices); err != nil {
		t.Fatal(err)
	}
	es := mapDevices(devices)
	if e := findEmit(es, observation.AttrDeviceClass, "f0:9f:c2:00:00:01"); e == nil || e.value == "" {
		t.Errorf("an access point lost its coarse class without the model table: %+v", e)
	}
	if e := findEmit(es, observation.AttrModel, "f0:9f:c2:00:00:01"); e == nil || e.value != "U7PG2" {
		t.Errorf("model without the table = %+v, want the controller's code", e)
	}
	if _, ok := resolveUniFiModel("U7PG2"); ok {
		t.Error("a model code resolved with no table")
	}
	if _, ok := resolveDeviceModel(flexInt{Val: 13, Set: true}, flexInt{}); ok {
		t.Error("a dev_id resolved with no table")
	}
	if _, ok := PortCount("USW Flex 2.5G 5"); ok {
		t.Error("a port count was found with no table")
	}
}
