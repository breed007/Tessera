package passive

import (
	"embed"
	"encoding/json"
	"io/fs"
	"strings"
)

// Apple devices report a precise hardware identifier in their mDNS _device-info
// TXT `model=` record — either a model identifier ("Mac16,7", "iPhone17,1") or,
// on some newer Macs, a board id ("J516sAP"). Both forms resolve to the exact
// marketing name here, which is far more accurate than a vendor fingerprint
// (UniFi, for one, mis-dates newer Macs). The device is telling us exactly what
// it is, so a hit here outranks any inferential classifier.
//
// apple_models.json is a flat {identifier-or-board: marketing-name} map built
// from AppleDB (https://appledb.dev, api.appledb.dev/device/main.json). Refresh
// by replacing the file.
//
// The file lives in data/ and is optional: removed, the table is empty with no
// code change, every lookup misses, and an Apple device is named from other
// evidence (data/README.md, NOTICE.md).
//
//go:embed data
var dataFS embed.FS

var appleModels = loadAppleModels(dataFS)

// loadAppleModels reads the table from fsys; a missing or malformed file is
// an empty table.
func loadAppleModels(fsys fs.FS) map[string]string {
	m := map[string]string{}
	raw, err := fs.ReadFile(fsys, "data/apple_models.json")
	if err != nil {
		return m
	}
	_ = json.Unmarshal(raw, &m)
	return m
}

// lookupAppleModel resolves a mDNS model= value to a marketing name, exact match
// only (identifiers and board ids are case-sensitive).
func lookupAppleModel(model string) (string, bool) {
	name, ok := appleModels[strings.TrimSpace(model)]
	return name, ok && name != ""
}

// appleOSForName derives the OS from a resolved marketing name (robust for both
// identifier and board-id inputs).
func appleOSForName(name string) string {
	switch {
	case strings.Contains(name, "Apple TV"):
		return "tvOS"
	case strings.Contains(name, "Apple Watch"):
		return "watchOS"
	case strings.Contains(name, "iPhone"), strings.Contains(name, "iPod"):
		return "iOS"
	case strings.Contains(name, "iPad"):
		return "iPadOS"
	case containsAnyStr(name, "MacBook", "iMac", "Mac mini", "Mac Studio", "Mac Pro"):
		return "macOS"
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
