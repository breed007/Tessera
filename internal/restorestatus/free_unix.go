//go:build unix

package restorestatus

import "syscall"

// Free is the space an unprivileged process can use on the file system
// that holds dir.
func Free(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return int64(uint64(st.Bavail) * uint64(st.Bsize)), true
}
