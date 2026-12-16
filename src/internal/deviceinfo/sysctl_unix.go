//go:build darwin || freebsd || netbsd || openbsd

package deviceinfo

import "golang.org/x/sys/unix"

// sysctlString reads a kernel value by name.
func sysctlString(name string) (string, bool) {
	value, err := unix.Sysctl(name)
	return value, err == nil && value != ""
}

// sysctlFlag reads a kernel value that is 0 or 1.
func sysctlFlag(name string) bool {
	value, err := unix.SysctlUint32(name)
	return err == nil && value == 1
}
