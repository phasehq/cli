package helper

import "errors"

// WireGuard's device has no NetBSD build, and phase up runs only on macOS and
// Linux, so on NetBSD the helper never opens one.
func (h *Helper) openDevice() error {
	return errors.New("phase up is not available on NetBSD")
}
