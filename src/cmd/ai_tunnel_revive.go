package cmd

import (
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/phasehq/cli/internal/tunnel/engine"
	"github.com/phasehq/cli/internal/tunnel/helper"
	"github.com/phasehq/cli/pkg/config"
)

// tunnelReviveBackoff is how long the hooks leave the tunnel alone after a
// start that failed, so a prompt is not slowed by the same failure each time.
// Tests shorten it.
var tunnelReviveBackoff = time.Minute

// tunnelHelperInstalled is helper.Installed; tests replace it.
var tunnelHelperInstalled = helper.Installed

// tunnelReviveMarker is the file whose age is that back-off.
func tunnelReviveMarker(directory string) string { return filepath.Join(directory, "revive.failed") }

// reviveTunnel starts the tunnel's engine again from a harness hook, where the
// human wants the tunnel (phase up ran, or phase ai enable's offer was taken)
// and it is not running: after a reboot, or after the engine died. It never
// asks for anything: the helper is installed and current, or nothing is
// done, and phase up is for the human to run. It says nothing either; the
// status line on the prompt reports what is read.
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
	if err := ensureTunnelHelper(io.Discard, false, false); err != nil {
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
// session's own proxy; otherwise through a running tunnel engine that is
// capturing. The hook-managed proxy alone reads only the traffic of commands
// in the Phase environment, never the harness's own.
func modelTrafficRead() bool {
	if proxies := leakLocate(); inSession(proxies) {
		return true
	}
	return tunnelReading()
}

// tunnelReading reports an engine of phase up that is capturing.
func tunnelReading() bool {
	directory, err := tunnelStateDirectory()
	if err != nil {
		return false
	}
	pid, running := tunnelEnginePID(directory)
	if !running {
		return false
	}
	status, err := engine.ReadStatus(directory)
	return err == nil && status.Ready && status.PID == pid
}
