package passive

import (
	"testing"
	"testing/fstest"
)

// Without data/apple_models.json an Apple model identifier names nothing and
// the device keeps a coarse class; a missing or malformed file is an empty
// table, not an error.
func TestAppleModelsAreOptional(t *testing.T) {
	if m := loadAppleModels(fstest.MapFS{"data/README.md": {Data: []byte("x")}}); m == nil || len(m) != 0 {
		t.Errorf("missing file: got %v, want an empty table", m)
	}
	if m := loadAppleModels(fstest.MapFS{"data/apple_models.json": {Data: []byte("[")}}); len(m) != 0 {
		t.Errorf("malformed file: got %v, want an empty table", m)
	}

	saved := appleModels
	appleModels = map[string]string{}
	t.Cleanup(func() { appleModels = saved })
	if _, ok := lookupAppleModel("Mac16,7"); ok {
		t.Error("an identifier resolved with no table")
	}
	if dev, _, precise := classifyMDNSModel("Mac16,7"); dev != "computer" || precise {
		t.Errorf("Mac16,7 without the table → %q/%v, want coarse computer/false", dev, precise)
	}
}
