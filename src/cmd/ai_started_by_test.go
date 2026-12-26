package cmd

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/phasehq/cli/internal/tunnel/helper"
	"github.com/phasehq/cli/pkg/ai"
	"github.com/phasehq/cli/pkg/censor"
	"github.com/phasehq/cli/pkg/config"
	"github.com/phasehq/cli/pkg/util"
	"github.com/spf13/cobra"
)

func TestHarnessForAIToolKnowsBothNamesOfATool(t *testing.T) {
	for tool, want := range map[string]string{
		// The names a tool's environment marker gives.
		"claude-code": ai.HarnessClaudeCode,
		"codex":       ai.HarnessCodex,
		"opencode":    ai.HarnessOpenCode,
		"cursor":      ai.HarnessCursor,
		// The name its process gives, where that differs.
		"claude":   ai.HarnessClaudeCode,
		" Codex\n": ai.HarnessCodex,
		// AGENT=<name> of a tool Phase has no integration for, and no tool.
		"goose": "",
		"amp":   "",
		"":      "",
	} {
		if got := harnessForAITool(tool); got != want {
			t.Errorf("harnessForAITool(%q) = %q, want %q", tool, got, want)
		}
	}
}

// An AI tool that ran enable is told what it does next and the one thing left
// to the human. It is not handed a prompt to paste, and never the canary.
func TestFormatAIEnableSummaryForAnAIToolSaysWhatItDoesNext(t *testing.T) {
	agent := &config.UserConfig{PrincipalType: config.PrincipalAgent}
	cfg := &config.AIConfig{Enabled: true}
	for _, test := range []struct {
		harness, startedBy, restart string
	}{
		{ai.HarnessClaudeCode, "claude-code", "Restart Claude Code only if it does not pick up Phase."},
		{ai.HarnessClaudeCode, "claude", "Restart Claude Code only if it does not pick up Phase."},
		{ai.HarnessCodex, "codex", "Restart Codex only if it does not pick up Phase."},
		{ai.HarnessOpenCode, "opencode", "Restart OpenCode only if it does not pick up Phase."},
	} {
		t.Run(test.startedBy, func(t *testing.T) {
			target, _ := ai.SkillTargetByID(test.harness)
			summary := formatAIEnableSummary(target, cfg, agent, nil, nil, test.startedBy)
			want := "\n" + util.BoldGreen("✅ Phase AI enabled for "+target.Name) + "\n"
			if test.harness == ai.HarnessCodex {
				want += "\n" + util.Bold("Before Codex can use Phase:") + "\n" +
					"   1. Open the Codex CLI, run /hooks, and trust every hook from " + ai.CodexBootstrapPluginName + "@" + ai.CodexBootstrapMarketplaceName + ".\n"
			}
			want += "\n" + util.Bold("👉 Next, for the AI tool that ran this:") + "\n" +
				"   1. Run `phase ai status`. Phase hands an Agent login secret values only while it reads this session's model traffic.\n" +
				"      The human turns that on " + modelTrafficHow() + ". Ask them to; do not work around it.\n" +
				"   2. " + test.restart + " Tell the human if that is needed.\n" +
				"   3. `phase ai guide` lists what you can ask Phase for.\n"
			if summary != want {
				t.Fatalf("summary:\n%s\nwant:\n%s", summary, want)
			}
			for _, never := range []string{censor.Canary(), "phase_interceptor_working", "and say:", "Final step"} {
				if strings.Contains(summary, never) {
					t.Fatalf("the summary for an AI tool holds %q:\n%s", never, summary)
				}
			}
		})
	}
}

func TestFormatAIEnableSummaryForGrokBuildSaysWhatItCannotDo(t *testing.T) {
	cursor, _ := ai.SkillTargetByID(ai.HarnessCursor)
	summary := formatAIEnableSummary(cursor, &config.AIConfig{Enabled: true}, &config.UserConfig{PrincipalType: config.PrincipalAgent}, nil, nil, "cursor")
	for _, required := range []string{
		"👉 Next, for the AI tool that ran this:",
		"   1. Connections work in Grok Build. Phase does not read Grok Build's model traffic in this version,\n",
		"      so an Agent login is handed no secret values there. Tell the human.\n",
		"   2. Reload the Grok Build window only if it does not pick up Phase. Tell the human if that is needed.\n",
	} {
		if !strings.Contains(summary, required) {
			t.Fatalf("Grok Build summary missing %q:\n%s", required, summary)
		}
	}
	if strings.Contains(summary, "phase ai status") || strings.Contains(summary, "phase up") {
		t.Fatalf("Grok Build's model traffic is never read, so there is nothing to turn on:\n%s", summary)
	}
}

// With no person at the keyboard and no tool Phase knows above it, enable has
// no one to ask, and says which flag answers the question. It stops before
// anything is written.
func TestAIEnableWithNoOneToAskNeedsAHarness(t *testing.T) {
	isolateAISetup(t)
	for _, startedBy := range []string{"", "goose"} {
		startedByForTest(t, startedBy)
		command := &cobra.Command{}
		command.SetContext(context.Background())
		err := runAIEnable(command, nil)
		if err == nil || !strings.Contains(err.Error(), "pass --harness claude-code, codex, opencode, cursor or copilot") {
			t.Fatalf("enable started by %q with no terminal: err = %v", startedBy, err)
		}
		if _, statErr := os.Stat(config.AIConfigPath); !os.IsNotExist(statErr) {
			t.Fatalf("a refused enable wrote ai.json: %v", statErr)
		}
	}
}

// Turning Phase off is a person's to do: a model must not be able to turn off
// what watches it. Either way of telling a tool apart refuses.
func TestDisableAndDownAreRefusedToAnAITool(t *testing.T) {
	isolateAISetup(t)
	for _, test := range []struct{ startedBy, name string }{
		{"claude-code", "Claude Code"},
		{"claude", "Claude Code"},
		{"codex", "Codex"},
		{"goose", "goose"},
	} {
		startedByForTest(t, test.startedBy)
		err := runAIDisableForTest()
		want := "phase ai disable turns Phase off for every AI tool session on this machine, so only a person may run it, and this command was started by " + test.name + ". Ask the human to run it in a terminal of their own."
		if err == nil || err.Error() != want {
			t.Fatalf("disable started by %q: err = %v", test.startedBy, err)
		}
	}
	// Enable is open to a tool, except as a way to turn the tunnel off.
	startedByForTest(t, "claude")
	enable := &cobra.Command{}
	enable.Flags().Bool("tunnel", false, "")
	if err := enable.Flags().Set("tunnel", "false"); err != nil {
		t.Fatal(err)
	}
	if err := runAIEnable(enable, nil); err == nil || !strings.Contains(err.Error(), "phase ai enable --tunnel=false stops Phase reading") || !strings.Contains(err.Error(), "started by Claude Code") {
		t.Fatalf("enable --tunnel=false started by an AI tool: err = %v", err)
	}
	if !helper.Supported() {
		return
	}
	command := &cobra.Command{}
	command.SetContext(context.Background())
	err := runDown(command, nil)
	if err == nil || !strings.Contains(err.Error(), "phase down stops Phase reading") || !strings.Contains(err.Error(), "started by Claude Code") {
		t.Fatalf("down started by an AI tool: err = %v", err)
	}
}

// The marker in a tool's environment is read first; without one, the tool
// among this process's parents is what names it.
func TestAIToolStartedThisReadsTheEnvironmentMarkerFirst(t *testing.T) {
	for _, marker := range []string{"CLAUDECODE", "CURSOR_AGENT", "CODEX", "OPENCODE", "AGENT"} {
		t.Setenv(marker, "")
	}
	t.Setenv("CODEX", "1")
	if got := aiToolAboveThisProcess(); got != "codex" {
		t.Fatalf("aiToolAboveThisProcess() = %q, want codex", got)
	}
}

// printedBy returns what run wrote to standard output.
func printedBy(t *testing.T, run func()) string {
	t.Helper()
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	done := make(chan string)
	go func() {
		payload, _ := io.ReadAll(reader)
		done <- string(payload)
	}()
	run()
	os.Stdout = original
	_ = writer.Close()
	return <-done
}

// The whole of enable as an AI tool runs it: no flag names the tool and no one
// is asked anything, the tool that started it is the one set up, and the last
// thing printed speaks to that tool.
func TestAIEnableStartedByAnAIToolSetsThatToolUpWithoutAsking(t *testing.T) {
	home, _ := isolateAISetup(t)
	originalConfig := config.ConfigFilePath
	config.ConfigFilePath = filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(func() { config.ConfigFilePath = originalConfig })
	// The name a tool's process gives, as when its environment marker was cleared.
	startedByForTest(t, "claude")

	command := &cobra.Command{}
	command.Flags().String("path", "", "")
	command.Flags().String("harness", "", "")
	command.Flags().String("workflow", "", "")
	command.Flags().Bool("trust-ca", false, "")
	command.Flags().Bool("tunnel", false, "")
	command.SetContext(context.Background())

	var err error
	printed := printedBy(t, func() { err = runAIEnable(command, nil) })
	if err != nil {
		t.Fatalf("enable started by an AI tool: %v\n%s", err, printed)
	}
	for _, required := range []string{
		"🤖 Started by Claude Code: setting Phase up for it.\n",
		"✅ Phase AI enabled for Claude Code",
		"👉 Next, for the AI tool that ran this:",
		"   3. `phase ai guide` lists what you can ask Phase for.\n",
	} {
		if !strings.Contains(printed, required) {
			t.Fatalf("enable started by an AI tool did not print %q:\n%s", required, printed)
		}
	}
	for _, never := range []string{censor.Canary(), "Final step", "and say:"} {
		if strings.Contains(printed, never) {
			t.Fatalf("enable started by an AI tool printed %q:\n%s", never, printed)
		}
	}
	if !strings.HasSuffix(printed, "`phase ai guide` lists what you can ask Phase for.\n") {
		t.Fatalf("what the tool does next must be last:\n%s", printed)
	}

	cfg := config.LoadAIConfig()
	if cfg == nil || !cfg.Enabled || !slices.Contains(cfg.ConfiguredHarnessIDs(), ai.HarnessClaudeCode) || cfg.Tunnel {
		t.Fatalf("saved setup = %#v", cfg)
	}
	skill := filepath.Join(home, ".claude", "skills", ai.SkillName, "SKILL.md")
	if _, statErr := os.Stat(skill); statErr != nil {
		t.Fatalf("the skill was not installed for Claude Code: %v", statErr)
	}
}
