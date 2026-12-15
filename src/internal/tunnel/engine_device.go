//go:build !netbsd

package tunnel

import (
	"context"
	"fmt"
	"strings"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// EngineDevice is the engine's end of the tunnel: WireGuard into the stack.
type EngineDevice struct {
	device *device.Device
	// stack is told which source addresses are whose whenever the peers change.
	stack      *Stack
	cancel     context.CancelFunc
	privateKey string
	PublicKey  string
	Port       int
}

// StartEngineDevice listens for the helper on 127.0.0.1:port.
func StartEngineDevice(stack *Stack, port int) (*EngineDevice, error) {
	private, public, err := NewKeyPair()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	tunDevice := &stackDevice{stack: stack, events: make(chan tun.Event, 1), ctx: ctx}
	tunDevice.events <- tun.EventUp
	wg := device.NewDevice(tunDevice, &LoopbackBind{}, device.NewLogger(device.LogLevelError, "phase tunnel: "))
	if err := wg.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", private, port)); err != nil {
		cancel()
		wg.Close()
		return nil, err
	}
	if err := wg.Up(); err != nil {
		cancel()
		wg.Close()
		return nil, err
	}
	return &EngineDevice{device: wg, stack: stack, cancel: cancel, privateKey: private, PublicKey: public, Port: port}, nil
}

// SetPeer accepts the helper's key. Any source address is allowed, because a
// connection opened before the routes changed keeps its old address.
func (d *EngineDevice) SetPeer(peerPublicKey string) error {
	if !ValidKey(peerPublicKey) {
		return fmt.Errorf("the helper's key is malformed")
	}
	return d.setPeers([]peer{{id: LocalPeer, publicKey: peerPublicKey, sources: everySource}})
}

// setPeers replaces the peers WireGuard takes packets from. The stack is told
// the same ranges, so a flow is named after the peer WireGuard took it from.
func (d *EngineDevice) setPeers(peers []peer) error {
	var config strings.Builder
	config.WriteString("replace_peers=true\n")
	for _, peer := range peers {
		// A key is written into WireGuard's configuration as it is.
		if !ValidKey(peer.publicKey) {
			return fmt.Errorf("a peer's key is malformed")
		}
		fmt.Fprintf(&config, "public_key=%s\n", peer.publicKey)
		for _, source := range peer.sources {
			fmt.Fprintf(&config, "allowed_ip=%s\n", source)
		}
	}
	if err := d.device.IpcSet(config.String()); err != nil {
		return err
	}
	d.stack.setPeers(peers)
	return nil
}

// Close stops the device.
func (d *EngineDevice) Close() {
	d.cancel()
	d.device.Close()
}
