package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/breed007/Tessera/internal/app"
)

// The marketing version is pinned by hand in five places. A release bumps
// them together; this fails when one is left behind.
func TestVersionIsPinnedTheSameEverywhere(t *testing.T) {
	want := version
	if app.Version != want {
		t.Errorf("internal/app Version = %q, cmd/tessera version = %q", app.Version, want)
	}
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	checks := []struct {
		file string
		re   *regexp.Regexp
	}{
		{"Makefile", regexp.MustCompile(`(?m)^VERSION \?= (\S+)$`)},
		{".goreleaser.yaml", regexp.MustCompile(`version_template: "([^~"]+)~snapshot`)},
		{".goreleaser.yaml", regexp.MustCompile(`-X main\.version=(\S+)`)},
	}
	for _, c := range checks {
		m := c.re.FindStringSubmatch(read(c.file))
		if m == nil {
			t.Errorf("%s: no version found by %s", c.file, c.re)
		} else if m[1] != want {
			t.Errorf("%s: version %q, want %q", c.file, m[1], want)
		}
	}
	var spec struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := json.Unmarshal([]byte(read("internal/api/openapi.json")), &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Info.Version != want {
		t.Errorf("openapi.json info.version = %q, want %q", spec.Info.Version, want)
	}
}
