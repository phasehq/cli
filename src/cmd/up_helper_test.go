//go:build !windows

package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/tunnel/control"
	"github.com/phasehq/cli/internal/tunnel/engine"
	"github.com/phasehq/cli/internal/tunnel/helper"
	"github.com/phasehq/cli/pkg/version"
)

// The engine is started from the helper's own copy of Phase, which only root can
// change and which is the one program the helper lets attach. It is never started
// from the CLI, which the user's other programs can replace. It is told which CLI
// started it, because that CLI's own proxies run from another file than it does.
func TestTheEngineIsStartedFromTheHelpersOwnCopy(t *testing.T) {
	program, err := tunnelEngineProgram()
	if helper.Supported() {
		if err != nil || program != helper.InstalledPath || !filepath.IsAbs(program) {
			t.Fatalf("the engine is started from %q (%v)", program, err)
		}
	} else if !errors.Is(err, helper.ErrUnsupported) {
		t.Fatalf("with no helper, the engine is started from %q (%v)", program, err)
	}

	directory := t.TempDir()
	ran := filepath.Join(directory, "ran")
	copyOfPhase := filepath.Join(directory, "dev.phase.tunnel")
	script := "#!/bin/sh\necho \"$@\" > " + ran + ".new && mv " + ran + ".new " + ran + "\nsleep 60 &\nchild=$!\ntrap \"kill $child; exit 0\" TERM\nwait\n"
	if err := os.WriteFile(copyOfPhase, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	original := tunnelEngineProgram
	tunnelEngineProgram = func() (string, error) { return copyOfPhase, nil }
	t.Cleanup(func() { tunnelEngineProgram = original })

	state := filepath.Join(directory, "state")
	pid, err := startTunnelEngine(state, "wf-1", []string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopTunnelProcess(pid) })
	var arguments []byte
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if arguments, err = os.ReadFile(ran); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the helper's copy was never run")
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if want := "tunnel engine --workflow wf-1 --routes 192.0.2.0/24 --cli " + self; strings.TrimSpace(string(arguments)) != want {
		t.Fatalf("the engine was started with %q, want %q", arguments, want)
	}
	if recorded, err := os.ReadFile(tunnelEnginePIDPath(state)); err != nil || string(recorded) != strconv.Itoa(pid) {
		t.Fatalf("the engine's process on record is %q (%v), and it is %d", recorded, err, pid)
	}

	// Where it can't be said which program that is, nothing is started.
	tunnelEngineProgram = func() (string, error) { return "", helper.ErrUnsupported }
	if _, err := startTunnelEngine(filepath.Join(directory, "other"), "", nil); !errors.Is(err, helper.ErrUnsupported) {
		t.Fatalf("got %v", err)
	}
}

// The engine runs from the helper's copy of Phase, so that copy is what has to be
// this version. In a terminal phase up installs the helper again whenever it is
// another version, or another protocol, and stops a running engine first: it is the
// old copy's. Where nobody is there to give a password it installs nothing: a helper
// of this protocol is used as it is, and anything else is an error that says what to
// run.
func TestPhaseUpKeepsTheHelperItsOwnVersion(t *testing.T) {
	if !helper.Supported() {
		t.Skip("the helper isn't available here")
	}
	const older = "0.0.1-older"
	if version.Version == older {
		t.Fatal("the test's older version is this one")
	}
	type helperThere struct {
		answers   bool
		status    control.Status
		installed bool
	}
	thisVersion := helperThere{answers: true, status: control.Status{Version: version.Version}, installed: true}
	anotherVersion := helperThere{answers: true, status: control.Status{Version: older}, installed: true}
	anotherProtocol := helperThere{answers: true, status: control.Status{Protocol: control.ProtocolVersion - 1, Version: older}, installed: true}
	for name, test := range map[string]struct {
		there                  helperThere
		interactive, reinstall bool
		engineRunning          bool
		installs               bool
		says                   string
		fails                  string
	}{
		"this version":                {there: thisVersion, interactive: true, says: "The Phase helper is installed and running.\n"},
		"this version, nobody to ask": {there: thisVersion, says: "The Phase helper is installed and running.\n"},
		"another version, in a terminal": {there: anotherVersion, interactive: true, engineRunning: true, installs: true,
			says: "Updating the Phase helper to this version of Phase."},
		"another version, nobody to ask": {there: anotherVersion, engineRunning: true,
			says: "from another version of Phase (" + older + "), not this one (" + version.Version + "): what this version changed in the tunnel isn't in effect yet. Run phase up in a terminal to update it."},
		"another protocol, in a terminal": {there: anotherProtocol, interactive: true, installs: true,
			says: "Updating the Phase helper to this version of Phase."},
		"another protocol, nobody to ask": {there: anotherProtocol,
			fails: "the Phase helper needs updating: run phase up in a terminal once"},
		"installed and not answering, nobody to ask": {there: helperThere{installed: true},
			fails: "the Phase helper needs updating: run phase up in a terminal once"},
		"no helper, nobody to ask": {fails: "the Phase helper isn't installed: run phase up in a terminal once"},
		"no helper, in a terminal": {interactive: true, installs: true, says: "Installing the Phase helper."},
		"asked to install it again, in a terminal": {there: thisVersion, interactive: true, reinstall: true, installs: true,
			says: "Updating the Phase helper to this version of Phase."},
		"asked to install it again, nobody to ask": {there: thisVersion, reinstall: true,
			fails: "the Phase helper needs updating: run phase up in a terminal once"},
	} {
		t.Run(name, func(t *testing.T) {
			directory := withTunnelStateDirectory(t)
			var fake *fakeTunnelHelper
			if test.there.answers {
				fake = startFakeTunnelHelper(t, test.there.status)
			}
			originalInstalled := tunnelHelperInstalled
			tunnelHelperInstalled = func() bool { return test.there.installed }
			t.Cleanup(func() { tunnelHelperInstalled = originalInstalled })
			ranSudo := filepath.Join(t.TempDir(), "sudo-ran")
			sudo := filepath.Join(t.TempDir(), "sudo")
			if err := os.WriteFile(sudo, []byte("#!/bin/sh\necho \"$@\" > "+ranSudo+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			originalSudo := sudoPath
			sudoPath = sudo
			t.Cleanup(func() { sudoPath = originalSudo })
			var exited chan struct{}
			if test.engineRunning {
				var pid int
				pid, exited = standInEngine(t, "phase")
				recordEngine(t, directory, pid)
			}

			var out bytes.Buffer
			err := ensureTunnelHelper(&out, directory, test.interactive, test.reinstall)
			if test.fails != "" {
				if err == nil || !strings.Contains(err.Error(), test.fails) {
					t.Fatalf("got %v, with %q", err, out.String())
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), test.says) {
				t.Fatalf("it said %q, and not %q", out.String(), test.says)
			}
			ran, ranErr := os.ReadFile(ranSudo)
			if installed := ranErr == nil; installed != test.installs {
				t.Fatalf("the helper was installed: %v (%q), want %v", installed, ran, test.installs)
			}
			if test.installs && !strings.Contains(string(ran), "tunnel install --uid "+strconv.Itoa(os.Getuid())) {
				t.Fatalf("sudo ran with %q", ran)
			}
			if !test.engineRunning {
				return
			}
			// The running engine is the old copy's: stopped before a new copy goes in,
			// and left alone where nothing is installed.
			if stopped := gone(exited, 500*time.Millisecond); stopped != test.installs {
				t.Fatalf("the running engine was stopped: %v, want %v", stopped, test.installs)
			}
			if test.installs {
				if !strings.Contains(out.String(), "Stopped the running engine.") || fake.askedTo(control.OpDown) != 1 {
					t.Fatalf("it said %q, and asked the helper to step aside %d times", out.String(), fake.askedTo(control.OpDown))
				}
				if strings.Index(out.String(), "Stopped the running engine.") > strings.Index(out.String(), "macOS will ask for your password now.") {
					t.Fatalf("the engine was stopped after the install began:\n%s", out.String())
				}
			}
		})
	}
}

// phase status says when the helper, and so the engine it runs, is not this version
// of Phase, and when the helper has turned the engine away.
func TestStatusSaysWhenTheHelperIsNotThisVersion(t *testing.T) {
	for name, test := range map[string]struct {
		status *control.Status
		want   string
	}{
		"no helper":                 {nil, ""},
		"this version":              {&control.Status{Protocol: control.ProtocolVersion, Version: version.Version}, ""},
		"a helper that doesn't say": {&control.Status{Protocol: control.ProtocolVersion}, ""},
		"another version":           {&control.Status{Protocol: control.ProtocolVersion, Version: "0.0.1-older"}, "The helper, and the engine it runs, are from another version of Phase (0.0.1-older), not this one (" + version.Version + "): what this version changed in the tunnel isn't in effect yet. Run phase up in a terminal to update them."},
		"another protocol":          {&control.Status{Protocol: control.ProtocolVersion - 1, Version: "0.0.1-older"}, "⚠️  The helper is from a version of Phase that this one doesn't use. Run phase up in a terminal to update it."},
	} {
		if got := tunnelHelperUpdateNote(test.status); got != test.want {
			t.Errorf("%s: %q", name, got)
		}
	}

	var out bytes.Buffer
	helperStatus := &control.Status{Protocol: control.ProtocolVersion, Version: "0.0.1-older", Reason: "phase up hasn't been run"}
	engineStatus := &engine.Status{Ready: true, Interface: "en0", HelperRefused: "only the engine the Phase helper was installed with may attach, and this program isn't it"}
	printTunnelStatus(&out, helperStatus, 4242, engineStatus, time.Now())
	said := out.String()
	for _, want := range []string{
		"🚇 Phase isn't in the path: phase up hasn't been run.\n",
		"   The helper, and the engine it runs, are from another version of Phase (0.0.1-older), not this one (" + version.Version + "): what this version changed in the tunnel isn't in effect yet. Run phase up in a terminal to update them.\n",
		"   Engine: running as you (pid 4242), leaving by en0.\n",
		"   ⚠️  The helper turned the engine away (only the engine the Phase helper was installed with may attach, and this program isn't it), so nothing goes through Phase. Run phase up --reinstall-helper in a terminal.\n",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("status doesn't say %q:\n%s", want, said)
		}
	}
}
