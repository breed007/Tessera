package main

import "syscall"

// dropPrivileges makes the process run as uid and gid, with no
// supplementary groups. On Linux, Go applies each call to every thread of
// the process (Go 1.16 and later), so nothing keeps running as root.
func dropPrivileges(uid, gid int) error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}
