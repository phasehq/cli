//go:build !darwin && !linux

package owner

// systemParent reads no process here: see ErrUnsupported.
func systemParent(int) (int, string, error) { return 0, "", ErrUnsupported }
