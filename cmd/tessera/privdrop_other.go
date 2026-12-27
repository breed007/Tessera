//go:build !linux

package main

// dropPrivileges is not offered off Linux, where Go's setuid does not
// cover every thread; reset-2fa hands the files back afterward instead.
func dropPrivileges(int, int) error { return errDropUnsupported }
