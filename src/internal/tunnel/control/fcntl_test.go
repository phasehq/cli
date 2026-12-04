//go:build unix

package control

import "golang.org/x/sys/unix"

// fcntl reads a descriptor's own flags.
func fcntl(descriptor uintptr) (int, error) {
	return unix.FcntlInt(descriptor, unix.F_GETFD, 0)
}
