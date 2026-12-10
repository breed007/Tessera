package naming

import "testing"

func TestVendor(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Example Networks, Inc.", "Example Networks"},
		{"Example Networks Inc", "Example Networks"},
		{"Example Networks, Inc", "Example Networks"},
		{"Example Networks INC.", "Example Networks"},
		{"Example Server Solutions GmbH", "Example Server Solutions"},
		{"Example Electronics Co.,Ltd", "Example Electronics"},
		{"Example Electronics Co., LTD", "Example Electronics"},
		{"Example Electronics Co., Ltd.", "Example Electronics"},
		{"Example Technology Singapore Pte. Ltd.", "Example Technology Singapore"},
		{"Example Technologies (Example Region) Limited", "Example Technologies (Example Region)"},
		{"Example Semiconductor Corp.", "Example Semiconductor"},
		{"Example Corporation", "Example"},
		{"Example Incorporated", "Example"},
		{"Example L.L.C.", "Example"},
		{"Example Group, Inc,", "Example Group"},
		{"  Example AB  ", "Example"},
		{"Example Holdings S.A.", "Example Holdings"},
		{"Example A/S", "Example"},
		// A legal form joined by "&" goes as a unit; no connector is left
		// dangling.
		{"Example GmbH & Co. KG", "Example"},
		{"Example & Co.", "Example"},
		{"Example & Co. Ltd", "Example"},
		{"Example Group - Ltd", "Example Group"},
		{"Example & Example", "Example & Example"},
		{"Example & Example Inc.", "Example & Example"},
		{"& Co.", "& Co."},
		// Non-breaking and other Unicode spaces separate words.
		{"Example Networks, Inc.", "Example Networks"},
		{"Example GmbH", "Example"},
		{"Example Electronics Co., Ltd. ", "Example Electronics"},
		// Not suffixes: kept.
		{"Example Corporate", "Example Corporate"},
		{"Example Solutions", "Example Solutions"},
		{"Example Registration Authority", "Example Registration Authority"},
		// A suffix in the middle is part of the name.
		{"Example Co Labs", "Example Co Labs"},
		// Never stripped to nothing.
		{"Inc.", "Inc."},
		{"Co., Ltd.", "Co., Ltd."},
		{"", ""},
	}
	for _, c := range cases {
		if got := Vendor(c.in); got != c.want {
			t.Errorf("Vendor(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsComponent(t *testing.T) {
	for _, m := range []string{
		"Espressif ESP32",
		"espressif esp8266",
		"Espressif Inc. ESP32-C3",
		"Espressif",
		"Quectel EG25-G",
		"Silicon Labs EFR32",
		"Qualcomm Atheros QCA9377",
		"u-blox SARA-R4",
	} {
		if !IsComponent(m) {
			t.Errorf("IsComponent(%q) = false, want true", m)
		}
	}
	for _, m := range []string{
		"",
		"Widget 4K",
		"Example Garage Controller", // a product built around a module
		"ESP Widget",                // a product name that only shares letters
		"EspressoMaker 3000",        // a maker's name must match as a whole word
		"Qualcomm Reference Phone",  // only "Qualcomm Atheros" is listed
		"Generic WiFi Device",
		// Left out of the table on purpose: makers that also sell finished
		// devices under their own name, and names that are ordinary words or
		// another company's.
		"Sierra Wireless AirLink Router",
		"Texas Instruments TI-84 Plus",
		"Microchip Implant Reader",
		"Murata Printer",
		"Lite-On Keyboard",
	} {
		if IsComponent(m) {
			t.Errorf("IsComponent(%q) = true, want false", m)
		}
	}
}

func TestLessSpecific(t *testing.T) {
	cases := []struct {
		cand, cur string
		want      bool
		why       string
	}{
		{"Widget 4K", "Widget 4K (3rd generation) Wi-Fi", true, "dropped qualifier"},
		{"Widget Pro", "Example Widget Pro", true, "dropped brand"},
		{"widget-4k", "Example Widget 4K (3rd generation)", true, "dropped words, other case and punctuation"},
		{"Example", "Example Widget", true, "maker only"},
		{"Model16", "Model16,8", true, "dropped identifier part"},
		{"Widget  Pro", "Example Widget Pro", true, "extra whitespace"},

		{"Widget 4K (3rd generation)", "Widget 4K", false, "more specific, not less"},
		{"Widget 4K", "Widget 4K", false, "identical"},
		{"Widget 4k", "Widget 4K", false, "same words, case only"},
		{"Widget-4K", "Widget 4K", false, "same words, punctuation only"},
		{"Phone 7", "Phone 7a", false, "different model: word matched whole"},
		{"Widget HD", "Widget 4K", false, "different model"},
		{"Widget Mini", "Widget Studio (M1 Max)", false, "different model sharing a word"},
		{"Pro Widget", "Example Widget Pro", false, "words out of order"},
		{"Widget 4", "Widget 4K", false, "truncated word is not a dropped word"},
		{"", "Widget 4K", false, "empty candidate"},
		{"()", "Widget 4K", false, "no words"},
		{"Widget 4K", "", false, "empty current"},
	}
	for _, c := range cases {
		if got := LessSpecific(c.cand, c.cur); got != c.want {
			t.Errorf("%s: LessSpecific(%q, %q) = %v, want %v", c.why, c.cand, c.cur, got, c.want)
		}
	}
}

// The relation must be strict, or a caller that moves to the more specific
// value could swap back and forth forever.
func TestLessSpecificIsStrict(t *testing.T) {
	vals := []string{"Widget", "widget", "Widget 4K", "Widget 4k", "Example Widget 4K", "Widget-4K", ""}
	for _, a := range vals {
		if LessSpecific(a, a) {
			t.Errorf("LessSpecific(%q, %q) = true", a, a)
		}
		for _, b := range vals {
			if LessSpecific(a, b) && LessSpecific(b, a) {
				t.Errorf("LessSpecific holds both ways for %q and %q", a, b)
			}
		}
	}
}
