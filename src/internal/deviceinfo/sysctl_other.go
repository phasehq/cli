//go:build !(darwin || freebsd || netbsd || openbsd)

package deviceinfo

// These systems have no kernel values by name that this package reads.
func sysctlString(string) (string, bool) { return "", false }
func sysctlFlag(string) bool             { return false }
