//go:build !windows

package deviceinfo

// Only Windows has a registry, and only there is the battery asked for.
func registryString(string, string) (string, bool) { return "", false }
func batteryState() (present, known bool)          { return false, false }
