package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Claude Code's own process is a Node program: it trusts the roots Node ships
// with, plus whatever NODE_EXTRA_CA_CERTS names, and never the macOS keychain
// where phase up trusts the Phase AI CA. So while phase up reads its model
// traffic, Claude Code has to be told about the CA itself. Claude Code reads
// its user settings file's "env" block into its process environment (it is
// where Anthropic documents proxy and gateway settings), so enable writes the
// variable there and disable takes it out again. A value the person set
// themselves is never replaced.

// claudeCAEnvironmentVariable is the variable set in Claude Code's settings.
const claudeCAEnvironmentVariable = "NODE_EXTRA_CA_CERTS"

// claudeSettingsPath is Claude Code's user settings file. CLAUDE_CONFIG_DIR
// moves it, as it moves the rest of Claude Code's files.
func claudeSettingsPath() (string, error) {
	if directory := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); directory != "" {
		return filepath.Join(directory, "settings.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".claude", "settings.json"), nil
}

// readClaudeSettings reads the settings file as a JSON object, keeping every
// member as it is. A missing file is an empty object.
func readClaudeSettings(path string) (settings map[string]any, mode os.FileMode, err error) {
	mode = 0o600
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, mode, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if info, statErr := os.Stat(path); statErr == nil {
		mode = info.Mode().Perm()
	}
	settings = map[string]any{}
	if len(bytes.TrimSpace(data)) == 0 {
		return settings, mode, nil
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, 0, fmt.Errorf("%s is not a JSON object: %w", path, err)
	}
	return settings, mode, nil
}

// writeClaudeSettings writes the settings file whole, through a temporary
// file beside it, so a crash leaves either the old file or the new one.
func writeClaudeSettings(path string, settings map[string]any, mode os.FileMode) error {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(settings); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary := path + ".phase-tmp"
	if err := os.WriteFile(temporary, buffer.Bytes(), mode); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}

// claudeEnvironment is the settings file's "env" block, or an error when the
// member is there but is not an object.
func claudeEnvironment(path string, settings map[string]any) (map[string]any, error) {
	raw, present := settings["env"]
	if !present || raw == nil {
		return nil, nil
	}
	env, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the env member of %s is not an object", path)
	}
	return env, nil
}

// setClaudeCAEnvironment points Claude Code's own process at the Phase AI CA
// bundle. It reports whether the file changed and, when the person has set
// the variable to something else, that value, which is left alone.
func setClaudeCAEnvironment(path, bundle string) (changed bool, kept string, err error) {
	settings, mode, err := readClaudeSettings(path)
	if err != nil {
		return false, "", err
	}
	env, err := claudeEnvironment(path, settings)
	if err != nil {
		return false, "", err
	}
	if current, _ := env[claudeCAEnvironmentVariable].(string); current != "" {
		if current == bundle {
			return false, "", nil
		}
		return false, current, nil
	}
	if env == nil {
		env = map[string]any{}
	}
	env[claudeCAEnvironmentVariable] = bundle
	settings["env"] = env
	return true, "", writeClaudeSettings(path, settings, mode)
}

// clearClaudeCAEnvironment takes the variable out again, only when it is the
// one enable set. An empty env block goes with it.
func clearClaudeCAEnvironment(path, bundle string) (removed bool, err error) {
	if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
		return false, nil
	}
	settings, mode, err := readClaudeSettings(path)
	if err != nil {
		return false, err
	}
	env, err := claudeEnvironment(path, settings)
	if err != nil {
		return false, err
	}
	if current, _ := env[claudeCAEnvironmentVariable].(string); current != bundle {
		return false, nil
	}
	delete(env, claudeCAEnvironmentVariable)
	if len(env) == 0 {
		delete(settings, "env")
	} else {
		settings["env"] = env
	}
	return true, writeClaudeSettings(path, settings, mode)
}

// pointClaudeCodeAtCA runs on enable for the Claude Code harness. It returns
// one line for the person, or "" when there is nothing to say.
func pointClaudeCodeAtCA() string {
	bundle, err := aiCAStore.BundlePath()
	if err != nil {
		return ""
	}
	path, err := claudeSettingsPath()
	if err != nil {
		return ""
	}
	changed, kept, err := setClaudeCAEnvironment(path, bundle)
	switch {
	case err != nil:
		return "Claude Code's settings were left alone (" + err.Error() + "); for phase up to read its model traffic, start Claude Code with " + claudeCAEnvironmentVariable + "=" + bundle
	case kept != "":
		return "Claude Code keeps its own " + claudeCAEnvironmentVariable + " (" + kept + "); add the Phase AI CA to that file for phase up to read Claude Code's model traffic: " + bundle
	case changed:
		return "Claude Code's own process trusts the Phase AI CA through " + claudeCAEnvironmentVariable + " in " + path
	}
	return ""
}
