//go:build !unix

package restorestatus

// Free is unknown where there is no statfs; the messages then leave the
// figure out.
func Free(string) (int64, bool) { return 0, false }
