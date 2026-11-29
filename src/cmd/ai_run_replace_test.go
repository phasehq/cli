package cmd

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/aiproxy"
	"github.com/phasehq/cli/pkg/ai"
	"github.com/spf13/cobra"
)

// replaceTestCommand is a command with phase ai run's flags, whose warnings
// are kept.
func replaceTestCommand(t *testing.T) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	command := &cobra.Command{}
	command.Flags().String("workflow", "", "")
	command.Flags().String("listen", aiproxy.DefaultProxyListenAddress, "")
	command.Flags().Bool("lockdown", false, "")
	command.Flags().String("harness", "", "")
	command.Flags().Bool(aiRunReplaceFlag, false, "")
	var warnings bytes.Buffer
	command.SetErr(&warnings)
	command.SetContext(context.Background())
	return command, &warnings
}

// countHookRuntimeStops lets the hand-off decide for real, and counts the
// stops it asks for in place of stopping anything.
func countHookRuntimeStops(t *testing.T) *int {
	t.Helper()
	stops := 0
	previous := aiRunPrepareHookRuntime
	aiRunPrepareHookRuntime = func(ctx context.Context, replace bool) (bool, int, error) {
		return prepareHookRuntimeCounting(ctx,
			func(context.Context, string, hookRuntimeState) error { stops++; return nil },
			func(context.Context) error { stops++; return nil },
			replace)
	}
	t.Cleanup(func() { aiRunPrepareHookRuntime = previous })
	return &stops
}

// hookRuntimeWithSessions is a healthy hook daemon that sessions are using.
func hookRuntimeWithSessions(t *testing.T, sessions ...string) hookRuntimeState {
	t.Helper()
	directory := withHookRuntimeDirectory(t)
	state := writeHealthyManualHandoffState(t, directory)
	for _, session := range sessions {
		if err := registerHarnessLease(ai.HarnessClaudeCode, session, time.Now().UTC().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	return state
}

func TestOnlyRunHasTheReplaceFlag(t *testing.T) {
	if flag := aiRunCmd.Flags().Lookup(aiRunReplaceFlag); flag == nil || flag.DefValue != "false" {
		t.Fatalf("phase ai run --replace = %v", flag)
	}
	if aiExecCmd.Flags().Lookup(aiRunReplaceFlag) != nil {
		t.Fatal("phase ai exec has --replace: it joins the hook daemon and never takes its place")
	}
}

func TestRunIsToldTheCommandThatReplacesTheProxySessionsHold(t *testing.T) {
	hookRuntimeWithSessions(t, "first", "second")
	stops := countHookRuntimeStops(t)
	command, warnings := replaceTestCommand(t)
	child := []string{"codex", "remote-control", "--no-daemon"}

	err := handOffHookRuntime(command, aiRuntimeHarnessChild, child, false)
	if err == nil {
		t.Fatal("the run took the proxy from the sessions using it without being asked to")
	}
	for _, want := range []string{
		"in use by 2 AI tool sessions",
		"\n  phase ai run --replace -- codex remote-control --no-daemon\n",
		"carry on without Phase until this command ends",
		"an AI tool is refused",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal does not say %q:\n%v", want, err)
		}
	}
	if *stops != 0 || warnings.Len() != 0 {
		t.Fatalf("refused run: stops=%d warnings=%q", *stops, warnings.String())
	}
}

func TestReplaceStopsTheProxyUnderItsSessionsAndSaysSo(t *testing.T) {
	hookRuntimeWithSessions(t, "only")
	stops := countHookRuntimeStops(t)
	command, warnings := replaceTestCommand(t)

	if err := handOffHookRuntime(command, aiRuntimeHarnessChild, []string{"codex"}, true); err != nil {
		t.Fatalf("--replace was refused: %v", err)
	}
	if *stops != 1 {
		t.Fatalf("hook daemon stops = %d, want 1", *stops)
	}
	if got := replacedSessionsNotice(3); !strings.Contains(got, "3 AI tool sessions that used it carry on without Phase") {
		t.Fatalf("notice for several sessions: %q", got)
	}
	if got := warnings.String(); !strings.Contains(got, "1 AI tool session that used it carries on without Phase") || !strings.Contains(got, "until this command ends") {
		t.Fatalf("the person was not told what the sessions lose: %q", got)
	}
}

func TestReplaceSaysNothingWhenNoSessionUsedTheProxy(t *testing.T) {
	hookRuntimeWithSessions(t)
	stops := countHookRuntimeStops(t)
	command, warnings := replaceTestCommand(t)

	if err := handOffHookRuntime(command, aiRuntimeHarnessChild, []string{"codex"}, true); err != nil {
		t.Fatal(err)
	}
	if *stops != 1 || warnings.Len() != 0 {
		t.Fatalf("idle daemon: stops=%d warnings=%q", *stops, warnings.String())
	}
}

func TestReplaceWaitsForACommandInFlight(t *testing.T) {
	state := hookRuntimeWithSessions(t, "only")
	directory, err := hookRuntimeDir()
	if err != nil {
		t.Fatal(err)
	}
	path, err := sessionLeasePath(directory, harnessLeaseID(ai.HarnessCodex, "command:in-flight"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := writeOwnerOnlyJSON(path, sessionLease{
		Version: hookRuntimeStateVersion, Generation: state.Generation, UpdatedAt: now,
		ExpiresAt: now.Add(harnessCommandLeaseTTL), Purpose: harnessCommandLeasePurpose,
	}); err != nil {
		t.Fatal(err)
	}
	stops := countHookRuntimeStops(t)
	command, _ := replaceTestCommand(t)

	err = handOffHookRuntime(command, aiRuntimeHarnessChild, []string{"codex"}, true)
	if err == nil || !strings.Contains(err.Error(), "Wait for that command to finish") {
		t.Fatalf("--replace during a wrapped command: %v", err)
	}
	if strings.Contains(err.Error(), "--replace") {
		t.Fatalf("a command in flight was answered with the flag that was already given: %v", err)
	}
	if *stops != 0 {
		t.Fatalf("the proxy was stopped under a command in flight: %d stops", *stops)
	}
}

func TestExecIsNotOfferedReplace(t *testing.T) {
	hookRuntimeWithSessions(t, "only")
	stops := countHookRuntimeStops(t)
	command, _ := replaceTestCommand(t)

	err := handOffHookRuntime(command, aiRuntimeOneOffChild, []string{"aws", "s3", "ls"}, false)
	if err == nil || !strings.Contains(err.Error(), "active Agent sessions") || strings.Contains(err.Error(), "--replace") {
		t.Fatalf("exec refusal = %v", err)
	}
	if *stops != 0 {
		t.Fatalf("exec stopped the proxy %d times", *stops)
	}
}

// A model that could stop the hook daemon could start a proxy of its own
// beside the tool it runs in, and that proxy would vouch for traffic it never
// sees. So the flag is a person's, and the refusal comes before anything else.
func TestReplaceIsRefusedToACommandAnAIToolStarted(t *testing.T) {
	hookRuntimeWithSessions(t, "only")
	stops := countHookRuntimeStops(t)
	previous := aiRunStartedBy
	aiRunStartedBy = func() string { return "claude" }
	t.Cleanup(func() { aiRunStartedBy = previous })
	command, _ := replaceTestCommand(t)
	if err := command.Flags().Set(aiRunReplaceFlag, "true"); err != nil {
		t.Fatal(err)
	}

	err := executeAIRuntimeCommand(command, []string{"codex", "remote-control"}, aiRuntimeHarnessChild)
	if err == nil || !strings.Contains(err.Error(), "only a person may ask for it") || !strings.Contains(err.Error(), "Claude Code") {
		t.Fatalf("--replace from an AI tool: %v", err)
	}
	if *stops != 0 {
		t.Fatalf("the proxy was stopped for an AI tool: %d stops", *stops)
	}
}

func TestTheReplaceCommandIsTheOneThatWasGiven(t *testing.T) {
	command, _ := replaceTestCommand(t)
	for name, value := range map[string]string{"workflow": "wf 1", "lockdown": "true", "harness": "desk"} {
		if err := command.Flags().Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	got := replaceCommandLine(command, []string{"claude", "--name", "build box", "it's"})
	want := `phase ai run --replace --workflow 'wf 1' --harness desk --lockdown -- claude --name 'build box' 'it'"'"'s'`
	if got != want {
		t.Fatalf("command line\n got %s\nwant %s", got, want)
	}
	// Flags left alone are not written out.
	plain, _ := replaceTestCommand(t)
	if got := replaceCommandLine(plain, []string{"codex"}); got != "phase ai run --replace -- codex" {
		t.Fatalf("plain command line = %s", got)
	}
}
