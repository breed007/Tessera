//go:build !linux

package main

// dropPrivileges is offered on Linux only. Elsewhere reset-2fa run as root
// refuses a database another account owns rather than open it as root.
func dropPrivileges(int, int) error { return errDropUnsupported }
