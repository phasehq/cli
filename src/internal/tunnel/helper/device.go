//go:build !netbsd

package helper

import (
	"fmt"

	"github.com/phasehq/cli/internal/tunnel"
	"golang.zx2c4.com/wireguard/device"
)

func (h *Helper) openDevice() error {
	if err := h.opts.System.CheckRange(); err != nil {
		return err
	}
	tunDevice, name, err := h.opts.System.CreateDevice(tunnel.MTU)
	if err != nil {
		return fmt.Errorf("create the tunnel device: %w", err)
	}
	wg := device.NewDevice(tunDevice, &tunnel.LoopbackBind{}, device.NewLogger(device.LogLevelError, "phase helper: "))
	if err := h.opts.System.Configure(name); err != nil {
		wg.Close()
		return err
	}
	if err := wg.IpcSet("private_key=" + h.privateKey + "\n"); err != nil {
		wg.Close()
		return err
	}
	if err := wg.Up(); err != nil {
		wg.Close()
		return err
	}
	h.deviceName, h.wg = name, wg
	return nil
}
