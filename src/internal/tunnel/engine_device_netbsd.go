package tunnel

import "errors"

// WireGuard's device has no NetBSD build, and phase up runs only on macOS and
// Linux, so on NetBSD the engine's device is never started.
var errNoWireGuard = errors.New("phase up is not available on NetBSD")

// EngineDevice is the engine's end of the WireGuard tunnel.
type EngineDevice struct {
	PublicKey string
}

// StartEngineDevice is refused here.
func StartEngineDevice(*Stack, int) (*EngineDevice, error) { return nil, errNoWireGuard }

// SetPeer is refused here.
func (d *EngineDevice) SetPeer(string) error { return errNoWireGuard }

// Close does nothing here.
func (d *EngineDevice) Close() {}
