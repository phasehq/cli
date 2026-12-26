package cmd

import (
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/phasehq/cli/internal/tunnel/control"
	"github.com/phasehq/cli/internal/tunnel/helper"
	"github.com/phasehq/cli/pkg/config"
)

// tunnelReviveBackoff is how long the hooks leave the tunnel alone after a
// start that failed, so a prompt is not slowed by the same failure each time.
// Tests shorten it.
var tunnelReviveBackoff = time.Minute

// tunnelReviveMarker is the file whose age is that back-off.
func tunnelReviveMarker(directory string) string { return filepath.Join(directory, "revive.failed") }

// reviveTunnel starts the tunnel's engine again from a harness hook, where the
// human wants the tunnel (phase up ran, or phase ai enable's offer was taken)
// and it is not running: after a reboot, or after the engine died. It never
// asks for anything: a helper of this CLI's protocol answers, and the engine
// is started from that helper's copy of Phase, or nothing is done and phase up
// is for the human to run. It says nothing either; the status line on the
// prompt reports what is read.
func reviveTunnel() {
	if !helper.Supported() {
		return
	}
	cfg := config.LoadAIConfig()
	if cfg == nil || !cfg.Enabled || !cfg.Tunnel {
		return
	}
	directory, err := tunnelStateDirectory()
	if err != nil {
		return
	}
	if _, running := tunnelEnginePID(directory); running {
		return
	}
	if !tunnelHelperInstalled() {
		return
	}
	marker := tunnelReviveMarker(directory)
	if info, err := os.Stat(marker); err == nil && time.Since(info.ModTime()) < tunnelReviveBackoff {
		return
	}
	if err := ensureTunnelHelper(io.Discard, directory, false, false); err != nil {
		noteReviveFailure(marker)
		return
	}
	if err := ensureTunnelEngine(io.Discard, directory, cfg.DefaultWorkflowID, nil); err != nil {
		noteReviveFailure(marker)
		return
	}
	_ = os.Remove(marker)
}

func noteReviveFailure(marker string) {
	_ = os.MkdirAll(filepath.Dir(marker), 0o700)
	_ = os.WriteFile(marker, nil, 0o600)
}

// modelTrafficRead reports whether Phase reads this session's model traffic:
// inside a session that phase ai run or phase ai exec opened, through the
// session's own proxy; otherwise through the tunnel, while it is capturing.
// The hook-managed proxy alone reads only the traffic of commands in the
// Phase environment, never the harness's own.
func modelTrafficRead() bool {
	if proxies := leakLocate(); inSession(proxies) && sessionReadsModelTraffic(proxies[0]) {
		return true
	}
	return tunnelCapturing()
}

// tunnelCapturing reports whether the helper is sending this machine's traffic
// to the engine phase up started. Only then does the engine's proxy see the
// model traffic. An engine that runs is not enough: it runs, and takes the
// values a command registers, while the helper has not started capturing yet,
// has stepped aside because the internet or the tunnel stopped answering, or
// has turned the engine away. The helper is asked, with a short wait: a helper
// that doesn't answer is not capturing for anyone to rely on. Tests replace it.
var tunnelCapturing = func() bool {
	if !helper.Supported() || tunnelHelperSocket == "" {
		return false
	}
	directory, err := tunnelStateDirectory()
	if err != nil {
		return false
	}
	pid, running := tunnelEnginePID(directory)
	if !running {
		return false
	}
	reply, err := control.Ask(tunnelHelperSocket, control.Request{Op: control.OpStatus}, time.Second)
	if err != nil || reply.Status == nil {
		return false
	}
	return reply.Status.Capturing && reply.Status.Attached && reply.Status.EnginePID == pid
}
