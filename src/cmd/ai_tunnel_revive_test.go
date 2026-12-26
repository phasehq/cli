//go:build !windows

package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/leakguard"
	"github.com/phasehq/cli/internal/tunnel/control"
	"github.com/phasehq/cli/internal/tunnel/engine"
	"github.com/phasehq/cli/internal/tunnel/helper"
	"github.com/phasehq/cli/pkg/config"
)

// wantTunnel writes an AI config that says the human wants the tunnel.
func wantTunnel(t *testing.T, enabled, tunnel bool) {
	t.Helper()
	originalAIConfig := config.AIConfigPath
	config.AIConfigPath = filepath.Join(t.TempDir(), "ai.json")
	t.Cleanup(func() { config.AIConfigPath = originalAIConfig })
	if err := config.SaveAIConfig(&config.AIConfig{Enabled: enabled, Tunnel: tunnel, DefaultWorkflowID: "wf-1"}); err != nil {
		t.Fatal(err)
	}
}

// countLaunches replaces the engine start with one that counts, and records a
// stand-in engine so the next look finds one running.
func countLaunches(t *testing.T) *int {
	t.Helper()
	launches := 0
	original := launchTunnelEngine
	launchTunnelEngine = func(directory, workflow string, routes []string) (int, error) {
		launches++
		if workflow != "wf-1" || len(routes) != 0 {
			t.Errorf("the engine was started for workflow %q with routes %v", workflow, routes)
		}
		pid, _ := standInEngine(t, "phase")
		recordEngine(t, directory, pid)
		return pid, nil
	}
	t.Cleanup(func() { launchTunnelEngine = original })
	return &launches
}

func installedHelper(t *testing.T, installed bool) {
	t.Helper()
	original := tunnelHelperInstalled
	tunnelHelperInstalled = func() bool { return installed }
	t.Cleanup(func() { tunnelHelperInstalled = original })
}

// A hook brings the engine back where the human wants the tunnel and it is
// not running, and only there: never where phase down was the last word,
// where Phase AI is off, where the helper was never installed, or where an
// engine already runs. It asks nobody for anything.
func TestAHookBringsTheEngineBackWhereTheTunnelIsWanted(t *testing.T) {
	if !helper.Supported() {
		t.Skip("there is no tunnel here")
	}
	for name, c := range map[string]struct {
		enabled, tunnel, installed, running bool
		want                                int
	}{
		"wanted":                 {true, true, true, false, 1},
		"phase down was last":    {true, false, true, false, 0},
		"Phase AI is off":        {false, true, true, false, 0},
		"no helper":              {true, true, false, false, 0},
		"an engine already runs": {true, true, true, true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			directory := withTunnelStateDirectory(t)
			wantTunnel(t, c.enabled, c.tunnel)
			installedHelper(t, c.installed)
			// A helper of this protocol and another version of Phase: used as it is.
			startFakeTunnelHelper(t, control.Status{Version: "0.0.1-older"})
			launches := countLaunches(t)
			if c.running {
				pid, _ := standInEngine(t, "phase")
				recordEngine(t, directory, pid)
			}
			reviveTunnel()
			reviveTunnel()
			if *launches != c.want {
				t.Fatalf("the engine was started %d times, want %d", *launches, c.want)
			}
			if _, err := os.Stat(tunnelReviveMarker(directory)); err == nil {
				t.Fatal("a start that was not tried, or worked, left a failure on record")
			}
		})
	}
}

// A helper of an earlier protocol let any program attach, and is never used:
// the hook starts nothing, and puts the failure on record. Putting it right
// needs the password, which is phase up's to ask for in a terminal.
func TestAHookNeverUsesAHelperOfAnEarlierProtocol(t *testing.T) {
	if !helper.Supported() {
		t.Skip("there is no tunnel here")
	}
	directory := withTunnelStateDirectory(t)
	wantTunnel(t, true, true)
	installedHelper(t, true)
	startFakeTunnelHelper(t, control.Status{Protocol: control.ProtocolVersion - 1, Version: "0.0.1-older"})
	launches := countLaunches(t)
	reviveTunnel()
	if *launches != 0 {
		t.Fatal("an engine was started for a helper of an earlier protocol")
	}
	if _, err := os.Stat(tunnelReviveMarker(directory)); err != nil {
		t.Fatalf("the failure was not put on record: %v", err)
	}
}

// A helper that is installed but not answering is the human's to see to with
// phase up: the hook starts nothing, and after a failure leaves the tunnel
// alone for a while, so a prompt is not slowed by the same failure each time.
func TestAHookBacksOffAfterAFailedStart(t *testing.T) {
	if !helper.Supported() {
		t.Skip("there is no tunnel here")
	}
	directory := withTunnelStateDirectory(t)
	wantTunnel(t, true, true)
	installedHelper(t, true)
	launches := countLaunches(t)
	// The socket names nothing that answers.
	original := tunnelHelperSocket
	tunnelHelperSocket = filepath.Join(t.TempDir(), "nobody.sock")
	t.Cleanup(func() { tunnelHelperSocket = original })
	reviveTunnel()
	if *launches != 0 {
		t.Fatalf("the engine was started with no helper answering")
	}
	marker := tunnelReviveMarker(directory)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the failure was not put on record: %v", err)
	}
	// The helper is back; within the back-off nothing is tried.
	startFakeTunnelHelper(t, control.Status{})
	reviveTunnel()
	if *launches != 0 {
		t.Fatal("the engine was started within the back-off")
	}
	// After it, it is.
	if err := os.Chtimes(marker, time.Now().Add(-2*tunnelReviveBackoff), time.Now().Add(-2*tunnelReviveBackoff)); err != nil {
		t.Fatal(err)
	}
	reviveTunnel()
	if *launches != 1 {
		t.Fatalf("the engine was started %d times after the back-off", *launches)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a start that worked left the failure on record")
	}
}

// Phase reads the session's model traffic inside a session phase ai run
// opened, or through the tunnel while the helper is capturing for the engine
// phase up started. A hook-managed proxy alone is not that, and nor is an engine
// that runs while the helper captures nothing, or captures for another.
func TestModelTrafficReadKnowsTheSessionAndTheTunnel(t *testing.T) {
	directory := withTunnelStateDirectory(t)
	hookDirectory := withHookRuntimeDirectory(t)
	noSession(t)
	if modelTrafficRead() {
		t.Fatal("read with nothing running")
	}
	_, proxyURL := newLeakControlProxy(t)
	hookProxyState(t, hookDirectory, proxyURL, os.Getpid())
	if modelTrafficRead() {
		t.Fatal("read with only the hook proxy")
	}
	pid, _ := standInEngine(t, "phase")
	recordEngine(t, directory, pid)
	// The engine says it is ready, and no helper answers.
	content, _ := json.Marshal(engine.Status{PID: pid, Ready: true})
	if err := os.WriteFile(engine.StatusPath(directory), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if modelTrafficRead() {
		t.Fatal("read on the engine's word, with no helper capturing")
	}
	for name, test := range map[string]struct {
		helper control.Status
		read   bool
	}{
		"the helper has stepped aside":         {control.Status{Attached: true, EnginePID: pid, Reason: "waiting for the internet"}, false},
		"the helper has let the engine go":     {control.Status{Capturing: true, EnginePID: pid}, false},
		"the helper captures for another":      {control.Status{Attached: true, Capturing: true, EnginePID: pid + 1}, false},
		"the helper captures for this engine":  {control.Status{Attached: true, Capturing: true, EnginePID: pid}, helper.Supported()},
		"a helper that can't say whose engine": {control.Status{Attached: true, Capturing: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			startFakeTunnelHelper(t, test.helper)
			if got := modelTrafficRead(); got != test.read {
				t.Fatalf("read: %v, want %v", got, test.read)
			}
		})
	}
	// A harness with Phase's hooks gives its shell the hook-managed proxy's
	// environment. That looks like a session and is not one that reads the
	// harness's model traffic: the harness was never started behind the proxy.
	lock := hookRuntimeLock{Version: hookRuntimeStateVersion, Generation: "generation-leak", PID: os.Getpid(), CreatedAt: time.Now().UTC()}
	if err := writeOwnerOnlyJSON(filepath.Join(hookDirectory, hookRuntimeLockFile), lock); err != nil {
		t.Fatal(err)
	}
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": proxyURL}
	previous := leakguard.Environment
	leakguard.Environment = func(key string) string { return environment[key] }
	t.Cleanup(func() { leakguard.Environment = previous })
	if modelTrafficRead() {
		t.Fatal("read in a shell that only has the hook-managed proxy's environment")
	}
	// A session phase ai run opened has a proxy of its own.
	_, sessionURL := newLeakControlProxy(t)
	environment["HTTPS_PROXY"] = sessionURL
	if !modelTrafficRead() {
		t.Fatal("not read inside a session phase ai run opened")
	}
}

// The status line tells the Agent when its model traffic is not read, what
// that means for it, and that the human turns the reading on.
func TestRuntimeStatusLineSaysWhenModelTrafficIsNotRead(t *testing.T) {
	ready := hookRuntimeHealth{ready: true}
	if line := runtimeStatusLine(ready); strings.Contains(line, "model traffic") {
		t.Fatalf("read, and the line says otherwise: %q", line)
	}
	ready.modelTrafficUnread = true
	line := runtimeStatusLine(ready)
	if !strings.HasPrefix(line, "Phase AI: proxy ready") || !strings.Contains(line, "not reading this session's model traffic") ||
		!strings.Contains(line, "refused for an Agent login") || !strings.Contains(line, "phase ai run") || !strings.Contains(line, "do not work around it") {
		t.Fatalf("unread: %q", line)
	}
	if helper.Supported() != strings.Contains(line, "phase up") {
		t.Fatalf("phase up is named only where there is a tunnel: %q", line)
	}
	// It is the human's to do, in the same words as the refusal.
	if !strings.Contains(errLeakModelTrafficUnread.Error(), modelTrafficHow()) || !strings.Contains(line, modelTrafficHow()) {
		t.Fatalf("the refusal and the status line differ on what to run:\n%s\n%s", errLeakModelTrafficUnread, line)
	}
	// An unavailable proxy says nothing of it: there is a bigger problem.
	if line := runtimeStatusLine(hookRuntimeHealth{modelTrafficUnread: true}); strings.Contains(line, "model traffic") {
		t.Fatalf("unavailable: %q", line)
	}
}

// The notice is for the session's start. A prompt that finds the proxy healthy
// reads its state and nothing else, so it never repeats the notice, whether or
// not anything reads the model traffic; and the notice tells the Agent to
// raise it once, only when the task needs secret values.
func TestThePromptOfAHealthySessionDoesNotRepeatTheModelTrafficNotice(t *testing.T) {
	if inspectHookRuntime(t.TempDir()).modelTrafficUnread {
		t.Fatal("reading the runtime's state said the model traffic is unread")
	}
	line := runtimeStatusLine(hookRuntimeHealth{ready: true, modelTrafficUnread: true})
	for _, want := range []string{"Connections work as they are", "Tell the human once, when the task needs secret values from Phase"} {
		if !strings.Contains(line, want) {
			t.Fatalf("the notice lacks %q: %q", want, line)
		}
	}
}
