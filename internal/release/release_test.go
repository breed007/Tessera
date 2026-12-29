package release

import (
	"os"
	"regexp"
	"testing"
)

// The release binaries' display version and the compiled release agree,
// so a release cannot ship gating on one version and showing another.
func TestReleaseVersionMatchesGoreleaser(t *testing.T) {
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`-X main\.version=([^ "]+)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no -X main.version in .goreleaser.yaml")
	}
	if string(m[1]) != Version {
		t.Errorf(".goreleaser.yaml sets main.version=%s, release.Version is %s", m[1], Version)
	}
}
