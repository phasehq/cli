package ai

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/phasehq/cli/pkg/config"
)

func TestDetectAIAgent(t *testing.T) {
	allKeys := []string{"CLAUDECODE", "CURSOR_AGENT", "CODEX", "OPENCODE", "AGENT"}
	clearAll := func(t *testing.T) {
		for _, k := range allKeys {
			t.Setenv(k, "")
		}
	}

	tests := []struct {
		name string
		key  string
		val  string
		want string
	}{
		{"claude-code", "CLAUDECODE", "1", "claude-code"},
		{"cursor", "CURSOR_AGENT", "1", "cursor"},
		{"codex", "CODEX", "1", "codex"},
		{"opencode", "OPENCODE", "1", "opencode"},
		{"agent-convention", "AGENT", "goose", "goose"},
		{"none", "", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearAll(t)
			if tt.key != "" {
				t.Setenv(tt.key, tt.val)
			}
			if got := DetectAIAgent(); got != tt.want {
				t.Fatalf("DetectAIAgent() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDetectAIAgentCommandPrefersChildExecutable(t *testing.T) {
	t.Setenv("CLAUDECODE", "")
	t.Setenv("CURSOR_AGENT", "")
	t.Setenv("CODEX", "1")
	t.Setenv("OPENCODE", "")
	t.Setenv("AGENT", "")

	for _, test := range []struct {
		command []string
		want    string
	}{
		{[]string{"/usr/local/bin/claude", "--print"}, "claude-code"},
		{[]string{`C:\\Tools\\codex.exe`}, "codex"},
		{[]string{"cursor-agent"}, "cursor"},
		// Grok Build, as Cursor is now named, starts as grok.
		{[]string{"grok"}, "cursor"},
		{[]string{"/Users/someone/.local/bin/grok", "-p", "hello"}, "cursor"},
		{[]string{"opencode"}, "opencode"},
		{[]string{"unknown-harness"}, "codex"},
		{nil, "codex"},
	} {
		if got := DetectAIAgentCommand(test.command); got != test.want {
			t.Fatalf("DetectAIAgentCommand(%q) = %q, want %q", test.command, got, test.want)
		}
	}
}

func TestShouldRedactFailsClosedForAnUnreadableAIConfig(t *testing.T) {
	t.Setenv("CLAUDECODE", "1")
	path := filepath.Join(t.TempDir(), "ai.json")
	original := config.AIConfigPath
	config.AIConfigPath = path
	t.Cleanup(func() { config.AIConfigPath = original })

	if ShouldRedact("sealed") {
		t.Fatal("redacted without an ai.json")
	}
	if err := os.WriteFile(path, []byte(`{"version":"3","enab`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !ShouldRedact("sealed") || !ShouldRedact("secret") || ShouldRedact("config") {
		t.Fatal("an unreadable ai.json must mask sealed and secret values")
	}
}

func TestShouldRedactHidesSecretAndSealedWhenAIModeIsEnabled(t *testing.T) {
	for _, name := range []string{"CLAUDECODE", "CURSOR_AGENT", "CODEX", "OPENCODE", "AGENT"} {
		t.Setenv(name, "")
	}
	original := config.AIConfigPath
	config.AIConfigPath = filepath.Join(t.TempDir(), "ai.json")
	t.Cleanup(func() { config.AIConfigPath = original })
	if err := config.SaveAIConfig(&config.AIConfig{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if ShouldRedact("sealed") || ShouldRedact("secret") {
		t.Fatal("redacted without an AI tool")
	}
	t.Setenv("CURSOR_AGENT", "1")
	if !ShouldRedact("sealed") || !ShouldRedact("secret") || ShouldRedact("config") {
		t.Fatal("enabled AI mode must hide sealed and secret values and show config values")
	}
	if err := config.SaveAIConfig(&config.AIConfig{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if ShouldRedact("sealed") || ShouldRedact("secret") {
		t.Fatal("redacted while AI mode is disabled")
	}
}

// For an Agent login only type config is shown; a type this build does not
// know, or a secret type in other case, is masked.
func TestShouldRedactForAnAgentShowsOnlyConfig(t *testing.T) {
	SetAgentLogin(true)
	t.Cleanup(func() { SetAgentLogin(false) })
	for _, shown := range []string{"config", " Config ", "CONFIG"} {
		if ShouldRedact(shown) {
			t.Errorf("type %q was masked", shown)
		}
	}
	for _, masked := range []string{"secret", "sealed", "SECRET", "Sealed", "", "static", "certificate", "configs"} {
		if !ShouldRedact(masked) {
			t.Errorf("type %q was shown to an Agent", masked)
		}
	}
}
