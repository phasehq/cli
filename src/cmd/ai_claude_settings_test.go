package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func readSettingsFile(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("%s: %v\n%s", path, err, data)
	}
	return settings
}

func TestClaudeSettingsPathFollowsClaudeConfigDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	if path, err := claudeSettingsPath(); err != nil || path != filepath.Join(home, ".claude", "settings.json") {
		t.Fatalf("default path: %q, %v", path, err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, "elsewhere"))
	if path, err := claudeSettingsPath(); err != nil || path != filepath.Join(home, "elsewhere", "settings.json") {
		t.Fatalf("path under CLAUDE_CONFIG_DIR: %q, %v", path, err)
	}
}

func TestEnableWritesTheCAVariableIntoClaudeCodesSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".claude", "settings.json")
	const bundle = "/home/me/.phase/ai/ca-bundle.pem"

	// No settings file yet: it is created with just the env block.
	changed, kept, err := setClaudeCAEnvironment(path, bundle)
	if err != nil || !changed || kept != "" {
		t.Fatalf("first write: changed=%v kept=%q err=%v", changed, kept, err)
	}
	settings := readSettingsFile(t, path)
	if env := settings["env"].(map[string]any); env["NODE_EXTRA_CA_CERTS"] != bundle || len(settings) != 1 {
		t.Fatalf("settings after the first write: %v", settings)
	}
	// Windows keeps no owner-only mode to check.
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("a new settings file is private: %v %v", info, err)
	}

	// Already set to the bundle: nothing changes, and the file is not rewritten.
	before, _ := os.Stat(path)
	if changed, kept, err := setClaudeCAEnvironment(path, bundle); err != nil || changed || kept != "" {
		t.Fatalf("second write: changed=%v kept=%q err=%v", changed, kept, err)
	}
	if after, _ := os.Stat(path); !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("an unchanged settings file was rewritten")
	}
}

func TestEnableKeepsEverythingElseInClaudeCodesSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	original := `{
  "permissions": {"allow": ["Bash(git status)"]},
  "env": {"ANTHROPIC_BASE_URL": "http://gateway.internal:4000", "FOO": "a<b>&c"},
  "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "/usr/local/bin/phase", "timeout": 45}]}]},
  "model": "opus"
}
`
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	const bundle = "/x/ca-bundle.pem"
	if changed, kept, err := setClaudeCAEnvironment(path, bundle); err != nil || !changed || kept != "" {
		t.Fatalf("write: changed=%v kept=%q err=%v", changed, kept, err)
	}
	settings := readSettingsFile(t, path)
	env := settings["env"].(map[string]any)
	if env["NODE_EXTRA_CA_CERTS"] != bundle || env["ANTHROPIC_BASE_URL"] != "http://gateway.internal:4000" || env["FOO"] != "a<b>&c" {
		t.Fatalf("env after the write: %v", env)
	}
	if settings["model"] != "opus" || settings["permissions"] == nil || settings["hooks"] == nil {
		t.Fatalf("other members were lost: %v", settings)
	}
	data, _ := os.ReadFile(path)
	// The escaped form of "<" is a backslash followed by u003c.
	if strings.Contains(string(data), string([]byte{92})+"u003c") || !strings.Contains(string(data), "a<b>&c") {
		t.Fatalf("HTML was escaped on the way: %s", data)
	}
	if hook := settings["hooks"].(map[string]any)["SessionStart"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any); hook["timeout"] != float64(45) {
		t.Fatalf("the hook's timeout changed: %v", hook)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o644 {
		t.Fatalf("an existing file's mode changed to %v", info.Mode().Perm())
	}
}

func TestEnableLeavesAVariableThePersonSetAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"env": {"NODE_EXTRA_CA_CERTS": "/etc/corp/ca.pem"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, kept, err := setClaudeCAEnvironment(path, "/x/ca-bundle.pem")
	if err != nil || changed || kept != "/etc/corp/ca.pem" {
		t.Fatalf("changed=%v kept=%q err=%v", changed, kept, err)
	}
	if env := readSettingsFile(t, path)["env"].(map[string]any); env["NODE_EXTRA_CA_CERTS"] != "/etc/corp/ca.pem" {
		t.Fatalf("the person's value was replaced: %v", env)
	}
	// Disable does not take the person's value either.
	if removed, err := clearClaudeCAEnvironment(path, "/x/ca-bundle.pem"); err != nil || removed {
		t.Fatalf("clear: removed=%v err=%v", removed, err)
	}
}

func TestDisableTakesOnlyItsOwnVariableOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	const bundle = "/x/ca-bundle.pem"
	if err := os.WriteFile(path, []byte(`{"env": {"NODE_EXTRA_CA_CERTS": "`+bundle+`", "KEEP": "1"}, "model": "opus"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if removed, err := clearClaudeCAEnvironment(path, bundle); err != nil || !removed {
		t.Fatalf("clear: removed=%v err=%v", removed, err)
	}
	settings := readSettingsFile(t, path)
	if env := settings["env"].(map[string]any); env["NODE_EXTRA_CA_CERTS"] != nil || env["KEEP"] != "1" || settings["model"] != "opus" {
		t.Fatalf("settings after the clear: %v", settings)
	}
	// With nothing else in it, the env block goes too.
	if err := os.WriteFile(path, []byte(`{"env": {"NODE_EXTRA_CA_CERTS": "`+bundle+`"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if removed, err := clearClaudeCAEnvironment(path, bundle); err != nil || !removed {
		t.Fatalf("clear: removed=%v err=%v", removed, err)
	}
	if settings := readSettingsFile(t, path); settings["env"] != nil {
		t.Fatalf("an empty env block was kept: %v", settings)
	}
	// No settings file: nothing to do, and none is created.
	missing := filepath.Join(t.TempDir(), "settings.json")
	if removed, err := clearClaudeCAEnvironment(missing, bundle); err != nil || removed {
		t.Fatalf("clear with no file: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("disable created a settings file")
	}
}

func TestASettingsFileThatIsNotJSONIsLeftAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setClaudeCAEnvironment(path, "/x/ca-bundle.pem"); err == nil {
		t.Fatal("a file that is not JSON was rewritten")
	}
	if data, _ := os.ReadFile(path); string(data) != "{not json" {
		t.Fatalf("the file changed: %s", data)
	}
	if err := os.WriteFile(path, []byte(`{"env": "not an object"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setClaudeCAEnvironment(path, "/x/ca-bundle.pem"); err == nil || !strings.Contains(err.Error(), "not an object") {
		t.Fatalf("an env member that is not an object: %v", err)
	}
}
