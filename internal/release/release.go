// Package release holds the release this source tree is, compiled in.
//
// Version gates behavior: the database compatibility check at start, in
// `tessera migrate`, and at restore compares against it. The version shown
// in the footer and by `tessera version` comes from the -X main.version
// build flag and may be anything (a Docker build passes "docker", a test
// build a git hash); it never gates anything. Bump Version at each release,
// with main.version in .goreleaser.yaml (TestReleaseVersionMatchesGoreleaser
// checks they agree).
package release

// Version is the release this source tree is, MAJOR.MINOR.PATCH.
const Version = "2.1.3"
