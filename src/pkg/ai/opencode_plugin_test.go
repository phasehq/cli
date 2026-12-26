package ai

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestInstallOpenCodePluginIsDependencyFreeAndIdempotent(t *testing.T) {
	home := t.TempDir()
	isolateHarnessHome(t, home)
	pluginPath := filepath.Join(home, ".config", "opencode", "plugins", OpenCodePluginName+".js")
	first := filepath.Join(home, "first-phase")
	if err := os.WriteFile(first, []byte("first"), 0o700); err != nil {
		t.Fatal(err)
	}
	shared, err := InstallSharedHookExecutable(first)
	if err != nil {
		t.Fatal(err)
	}
	installation, err := InstallOpenCodePlugin(pluginPath, shared.ExecutablePath, filepath.Join(home, ".phase", "ai", "env.json"))
	if err != nil {
		t.Fatal(err)
	}
	if installation.AdapterProtocol != HarnessAdapterProtocolVersion || installation.ExecutablePath != shared.ExecutablePath {
		t.Fatalf("unexpected OpenCode installation: %#v", installation)
	}
	payload, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, required := range []string{
		openCodeOwnershipMarker, `"tool.execute.before"`, `input.tool !== "bash"`,
		`if (!phaseControlTarget.test(command) || phaseManagedRuntime.test(command)) return null`,
		`catch {`, `incidental mention must never block ambient work`,
		`output.args.command = replacement`, `phase\.invalid`, `phaseManagedRuntime`,
		`__opencode-command`, "execFileSync",
		// OpenCode 2.x requires a default export with id and setup(); 1.x reads server().
		`export default phaseAIPlugin`, `id: "phase-ai-bootstrap"`, `server: phaseServer`, `setup: phaseSetup`,
		`context.tool.hook("execute.before"`, `event.tool !== "shell"`,
		// Transparent mode: the daemon-published environment is applied to every
		// shell, routing only while the proxy PID is alive; the daemon is kicked.
		`"shell.env"`, `context.shell.hook("create.before"`, `__opencode-session`, `phaseEnvironmentFile`,
		`process.kill(pid, 0)`, `env.PHASE_AI_ENABLED === "1"`,
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("OpenCode plugin missing %q: %s", required, source)
		}
	}
	for _, forbidden := range []string{
		"export const PhaseAIPlugin", "export const ", "export async function ",
		"phase ai run", `process.env.PHASE_AI_ENABLED`,
		`directManagedCommands`, `isDirectManagedCommand`, `commandWrappers`, `managedNetworkTarget`,
		`amazonaws.com`, `aws sts`, `psql`,
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("OpenCode plugin still contains global environment behavior or workaround guidance %q", forbidden)
		}
	}
	for _, forbidden := range []string{"PHASE_SERVICE_TOKEN", "AWS_SECRET_ACCESS_KEY", "HTTPS_PROXY="} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("OpenCode plugin contains runtime material %q", forbidden)
		}
	}
	if data, err := os.ReadFile(shared.ExecutablePath); err != nil || string(data) != "first" {
		t.Fatalf("unexpected installed helper: %q, %v", data, err)
	}

	second := filepath.Join(home, "second-phase")
	if err := os.WriteFile(second, []byte("second"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallSharedHookExecutable(second); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallOpenCodePlugin(pluginPath, shared.ExecutablePath, filepath.Join(home, ".phase", "ai", "env.json")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(shared.ExecutablePath); err != nil || string(data) != "second" {
		t.Fatalf("OpenCode helper was not refreshed: %q, %v", data, err)
	}
}

func TestInstalledOpenCodeOnlyDelegatesExplicitPhaseControlCalls(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test helper uses a POSIX script")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable")
	}
	home := t.TempDir()
	isolateHarnessHome(t, home)
	pluginPath := filepath.Join(home, OpenCodePluginName+".js")
	helper := filepath.Join(home, "phase-hook-v1")
	helperSource := "#!/bin/sh\nprintf '%s\\n' '{\"schemaVersion\":1,\"managed\":true,\"command\":\"phase-rewritten\"}'\n"
	if err := os.WriteFile(helper, []byte(helperSource), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallOpenCodePlugin(pluginPath, helper, filepath.Join(home, ".phase", "ai", "env.json")); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		Command string `json:"command"`
		Want    string `json:"want"`
	}{
		{Command: "git status && gh pr create --fill", Want: "git status && gh pr create --fill"},
		{Command: "aws sts get-caller-identity", Want: "aws sts get-caller-identity"},
		{Command: "psql postgres://localhost/test", Want: "psql postgres://localhost/test"},
		{Command: "curl https://sts.amazonaws.com", Want: "curl https://sts.amazonaws.com"},
		{Command: "phase ai exec -- curl http://phase.invalid/v1/status", Want: "phase ai exec -- curl http://phase.invalid/v1/status"},
		{Command: "/tmp/phase-dev ai exec -- curl http://phase.invalid/v1/status", Want: "/tmp/phase-dev ai exec -- curl http://phase.invalid/v1/status"},
		{Command: `C:/Phase/phase.exe ai exec -- curl http://phase.invalid/v1/status`, Want: `C:/Phase/phase.exe ai exec -- curl http://phase.invalid/v1/status`},
		{Command: "curl http://phase.invalid/v1/status", Want: "phase-rewritten"},
	}
	casesJSON, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	module := append([]byte(nil), source...)
	module = append(module, []byte("\nconst commandCases = "+string(casesJSON)+`;
// OpenCode 1.x contract: default.server() returns a hooks object.
const plugin = await phaseAIPlugin.server();
for (const item of commandCases) { const output = { args: { command: item.command } }; await plugin["tool.execute.before"]({ tool: "bash", sessionID: "test" }, output); const got = output.args.command; if (got !== item.want) throw new Error(JSON.stringify({ ...item, got, api: "server" })); }
// OpenCode 2.x contract: default.setup(context) registers tool.hook("execute.before").
const registered = {};
await phaseAIPlugin.setup({ tool: { hook: async (name, callback) => { registered[name] = callback; return { dispose: async () => {} }; } } });
if (typeof registered["execute.before"] !== "function") throw new Error("setup did not register execute.before");
// OpenCode 2.x names its command tool "shell".
for (const item of commandCases) { const event = { tool: "shell", sessionID: "test", input: { command: item.command, workdir: "/tmp" } }; await registered["execute.before"](event); if (event.input.command !== item.want) throw new Error(JSON.stringify({ ...item, got: event.input.command, api: "setup" })); }
const other = { tool: "read", sessionID: "test", input: { filePath: "http://phase.invalid/x" } };
await registered["execute.before"](other);
if (other.input.filePath !== "http://phase.invalid/x") throw new Error("non-bash tool input was modified");
`)...)
	modulePath := filepath.Join(home, "phase-ai-classifier.mjs")
	if err := os.WriteFile(modulePath, module, 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(node, modulePath).CombinedOutput(); err != nil {
		t.Fatalf("generated OpenCode delegation boundary failed: %v\n%s", err, output)
	}
	if err := os.Remove(helper); err != nil {
		t.Fatal(err)
	}
	fallbackModule := append([]byte(nil), source...)
	fallbackModule = append(fallbackModule, []byte(`
const fallbackPlugin = await phaseAIPlugin.server()
for (const command of ["aws sts get-caller-identity", "git commit -m 'mention phase.invalid'", "curl http://phase.invalid/v1/status"]) {
  const output = { args: { command } }
  await fallbackPlugin["tool.execute.before"]({ tool: "bash", sessionID: "test" }, output)
  if (output.args.command !== command) throw new Error(JSON.stringify({ command, got: output.args.command }))
}
`)...)
	fallbackPath := filepath.Join(home, "phase-ai-helper-unavailable.mjs")
	if err := os.WriteFile(fallbackPath, fallbackModule, 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(node, fallbackPath).CombinedOutput(); err != nil {
		t.Fatalf("unavailable OpenCode helper blocked ambient work: %v\n%s", err, output)
	}
}

func TestInstalledOpenCodePluginAppliesPublishedEnvironmentOnlyWhileProxyIsAlive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test helper uses a POSIX script")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable")
	}
	home := t.TempDir()
	isolateHarnessHome(t, home)
	// This test is of a session that no launcher started.
	t.Setenv("PHASE_AI_RUN_ENVIRONMENT", "")
	pluginPath := filepath.Join(home, OpenCodePluginName+".js")
	helper := filepath.Join(home, "phase-hook-v1")
	kickLog := filepath.Join(home, "kicks.log")
	helperSource := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + strconv.Quote(kickLog) + "\n"
	if err := os.WriteFile(helper, []byte(helperSource), 0o700); err != nil {
		t.Fatal(err)
	}
	environmentPath := filepath.Join(home, ".phase", "ai", "env.json")
	if err := os.MkdirAll(filepath.Dir(environmentPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallOpenCodePlugin(pluginPath, helper, environmentPath); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	module := append([]byte(nil), source...)
	module = append(module, []byte(`
import { writeFileSync, unlinkSync } from "node:fs"
const environmentFile = `+strconv.Quote(environmentPath)+`
const live = { schema: 1, pid: process.pid, proxyLive: true, set: { AWS_ACCESS_KEY_ID: "AKIADECOY", PGPASSWORD: "pg-decoy" }, proxy: { HTTPS_PROXY: "http://phase:capability@127.0.0.1:9543", PHASE_AI_ENABLED: "1" }, unset: ["AWS_PROFILE"] }
function check(condition, message) { if (!condition) throw new Error(message) }
writeFileSync(environmentFile, JSON.stringify(live))
// OpenCode 1.x contract: default.server()["shell.env"] mutates output.env.
const plugin = await phaseAIPlugin.server()
const output = { env: { AWS_PROFILE: "ambient", KEEP: "1" } }
await plugin["shell.env"]({ cwd: "/tmp" }, output)
check(output.env.AWS_ACCESS_KEY_ID === "AKIADECOY" && output.env.HTTPS_PROXY === "http://phase:capability@127.0.0.1:9543" && output.env.PHASE_AI_ENABLED === "1", "live environment was not applied: " + JSON.stringify(output.env))
check(!("AWS_PROFILE" in output.env) && output.env.KEEP === "1", "unset or unrelated keys mishandled: " + JSON.stringify(output.env))
// OpenCode 2.x contract: setup(context) registers shell.hook("create.before").
const hooks = {}
await phaseAIPlugin.setup({
  tool: { hook: async (name, callback) => { hooks["tool:" + name] = callback } },
  shell: { hook: async (name, callback) => { hooks["shell:" + name] = callback } },
})
check(typeof hooks["shell:create.before"] === "function", "setup did not register shell create.before")
const shell = { command: "aws sts get-caller-identity", cwd: "/tmp", env: { AWS_PROFILE: "ambient" } }
await hooks["shell:create.before"](shell)
check(shell.env.AWS_ACCESS_KEY_ID === "AKIADECOY" && shell.env.HTTPS_PROXY && !("AWS_PROFILE" in shell.env) && shell.command === "aws sts get-caller-identity", "2.x shell environment was not applied: " + JSON.stringify(shell))
// Windows matches variable names without regard to case.
const platform = Object.getOwnPropertyDescriptor(process, "platform")
Object.defineProperty(process, "platform", { value: "win32" })
const windows = { env: { Aws_Profile: "ambient", https_proxy: "http://ambient", Keep: "1" } }
await plugin["shell.env"]({}, windows)
Object.defineProperty(process, "platform", platform)
check(!Object.keys(windows.env).some((key) => key.toUpperCase() === "AWS_PROFILE") && windows.env.https_proxy === undefined && windows.env.HTTPS_PROXY && windows.env.Keep === "1", "Windows spellings were kept: " + JSON.stringify(windows.env))
// A dead proxy PID keeps decoys and drops routing.
writeFileSync(environmentFile, JSON.stringify({ ...live, pid: 999999999 }))
const degraded = { env: {} }
await plugin["shell.env"]({}, degraded)
check(degraded.env.AWS_ACCESS_KEY_ID === "AKIADECOY" && degraded.env.PGPASSWORD === "pg-decoy" && degraded.env.HTTPS_PROXY === undefined && degraded.env.PHASE_AI_ENABLED === undefined, "dead proxy routing leaked: " + JSON.stringify(degraded.env))
// An environment inherited from phase ai run is left alone.
writeFileSync(environmentFile, JSON.stringify(live))
const inherited = { env: { PHASE_AI_ENABLED: "1", HTTPS_PROXY: "http://inherited" } }
await plugin["shell.env"]({}, inherited)
check(inherited.env.HTTPS_PROXY === "http://inherited" && inherited.env.AWS_ACCESS_KEY_ID === undefined, "inherited environment was modified")
// No published environment means ambient credentials, untouched.
unlinkSync(environmentFile)
const missing = { env: { ONLY: "1" } }
await plugin["shell.env"]({}, missing)
check(Object.keys(missing.env).length === 1 && missing.env.ONLY === "1", "missing environment modified the shell")
`)...)
	modulePath := filepath.Join(home, "phase-ai-environment.mjs")
	if err := os.WriteFile(modulePath, module, 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(node, modulePath).CombinedOutput(); err != nil {
		t.Fatalf("OpenCode environment injection failed: %v\n%s", err, output)
	}
	kicks, err := os.ReadFile(kickLog)
	if err != nil {
		t.Fatalf("plugin never kicked the Phase daemon: %v", err)
	}
	if !strings.Contains(string(kicks), "ai __opencode-session --session pid-") {
		t.Fatalf("unexpected daemon kick: %s", kicks)
	}
	if strings.Count(string(kicks), "__opencode-session") != 1 {
		t.Fatalf("daemon kick was not throttled: %s", kicks)
	}
}

// OpenCode started by a launcher that keeps a file of its own names the shell
// file in PHASE_AI_RUN_ENVIRONMENT. Every shell then gets the JSON file beside
// it, which holds what the launcher's proxy gives commands now, and nothing
// of the hook daemon's: its file is not read and it is not kicked. A file that
// is gone leaves the shell as it was.
func TestInstalledOpenCodePluginAppliesTheLaunchersOwnEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test helper uses a POSIX script")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable")
	}
	home := t.TempDir()
	isolateHarnessHome(t, home)
	t.Setenv("PHASE_AI_RUN_ENVIRONMENT", "")
	pluginPath := filepath.Join(home, OpenCodePluginName+".js")
	helper := filepath.Join(home, "phase-hook-v1")
	kickLog := filepath.Join(home, "kicks.log")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> "+strconv.Quote(kickLog)+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	daemonPath := filepath.Join(home, ".phase", "ai", "env.json")
	runDirectory := filepath.Join(home, ".phase", "ai", "run", "4242-0123456789abcdef")
	if err := os.MkdirAll(runDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallOpenCodePlugin(pluginPath, helper, daemonPath); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(pluginPath)
	if err != nil {
		t.Fatal(err)
	}
	module := append([]byte(nil), source...)
	module = append(module, []byte(`
import { writeFileSync, unlinkSync } from "node:fs"
const daemonFile = `+strconv.Quote(daemonPath)+`
const runShellFile = `+strconv.Quote(filepath.Join(runDirectory, "env.sh"))+`
const runFile = `+strconv.Quote(filepath.Join(runDirectory, "env.json"))+`
const inherited = { PHASE_AI_ENABLED: "1", PHASE_AI_RUN_ENVIRONMENT: runShellFile, HTTPS_PROXY: "http://phase:run@127.0.0.1:9600", REPORTS_API_KEY: "reports-decoy", GH_ENTERPRISE_TOKEN: "ambient" }
function check(condition, message) { if (!condition) throw new Error(message) }
writeFileSync(daemonFile, JSON.stringify({ schema: 1, pid: process.pid, proxyLive: true, set: { AWS_ACCESS_KEY_ID: "AKIADAEMON" }, proxy: { HTTPS_PROXY: "http://phase:daemon@127.0.0.1:9543", PHASE_AI_ENABLED: "1" }, unset: [] }))
writeFileSync(runFile, JSON.stringify({ schema: 1, pid: process.pid, proxyLive: true, set: { REPORTS_API_KEY: "reports-decoy", GITHUB_TOKEN: "github-decoy-added-later" }, proxy: { HTTPS_PROXY: "http://phase:run@127.0.0.1:9600", PHASE_AI_ENABLED: "1", PHASE_AI_RUN_ENVIRONMENT: runShellFile }, unset: ["GH_ENTERPRISE_TOKEN"] }))
const plugin = await phaseAIPlugin.server()
// The shell is handed the variable.
const named = { env: { ...inherited } }
await plugin["shell.env"]({}, named)
check(named.env.GITHUB_TOKEN === "github-decoy-added-later" && named.env.REPORTS_API_KEY === "reports-decoy" && named.env.HTTPS_PROXY === "http://phase:run@127.0.0.1:9600" && !("GH_ENTERPRISE_TOKEN" in named.env) && named.env.AWS_ACCESS_KEY_ID === undefined, "the launcher's environment was not applied: " + JSON.stringify(named.env))
// OpenCode itself was started with the variable, and hands the shell nothing.
process.env.PHASE_AI_RUN_ENVIRONMENT = runShellFile
const bare = { env: {} }
await plugin["shell.env"]({}, bare)
check(bare.env.GITHUB_TOKEN === "github-decoy-added-later" && bare.env.AWS_ACCESS_KEY_ID === undefined, "the launcher's environment was not applied from the process: " + JSON.stringify(bare.env))
// OpenCode 2.x.
const hooks = {}
await phaseAIPlugin.setup({
  tool: { hook: async (name, callback) => { hooks["tool:" + name] = callback } },
  shell: { hook: async (name, callback) => { hooks["shell:" + name] = callback } },
})
const shell = { command: "gh api user", env: { ...inherited } }
await hooks["shell:create.before"](shell)
check(shell.env.GITHUB_TOKEN === "github-decoy-added-later" && shell.command === "gh api user", "2.x shell environment was not applied: " + JSON.stringify(shell))
// The Connection is removed again: the next shell is not given it.
writeFileSync(runFile, JSON.stringify({ schema: 1, pid: process.pid, proxyLive: true, set: { REPORTS_API_KEY: "reports-decoy" }, proxy: { HTTPS_PROXY: "http://phase:run@127.0.0.1:9600", PHASE_AI_ENABLED: "1" }, unset: ["GH_ENTERPRISE_TOKEN"] }))
const later = { env: { ...inherited } }
await plugin["shell.env"]({}, later)
check(later.env.GITHUB_TOKEN === undefined && later.env.REPORTS_API_KEY === "reports-decoy", "a removed Connection was still exported: " + JSON.stringify(later.env))
// The run has ended and taken its file away: the shell is left as it was,
// and the daemon's file is not used in its place.
unlinkSync(runFile)
const ended = { env: { ...inherited } }
await plugin["shell.env"]({}, ended)
check(JSON.stringify(ended.env) === JSON.stringify(inherited), "a missing file changed the shell: " + JSON.stringify(ended.env))
`)...)
	modulePath := filepath.Join(home, "phase-ai-run-environment.mjs")
	if err := os.WriteFile(modulePath, module, 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(node, modulePath).CombinedOutput(); err != nil {
		t.Fatalf("OpenCode run environment injection failed: %v\n%s", err, output)
	}
	if kicks, err := os.ReadFile(kickLog); err == nil {
		t.Fatalf("a session of a launcher kicked the hook daemon: %s", kicks)
	}
}

func TestUninstallOpenCodePluginPreservesForeignFile(t *testing.T) {
	home := t.TempDir()
	isolateHarnessHome(t, home)
	pluginPath := filepath.Join(home, ".config", "opencode", "plugins", OpenCodePluginName+".js")
	if err := os.MkdirAll(filepath.Dir(pluginPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pluginPath, []byte("export const Foreign = async () => ({})\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UninstallOpenCodePlugin(pluginPath); err == nil {
		t.Fatal("foreign OpenCode plugin was accepted for removal")
	}
	if _, err := os.Stat(pluginPath); err != nil {
		t.Fatalf("foreign OpenCode plugin was removed: %v", err)
	}
}

func TestUninstallOpenCodePluginRemovesOwnedFiles(t *testing.T) {
	home := t.TempDir()
	isolateHarnessHome(t, home)
	pluginPath := filepath.Join(home, ".config", "opencode", "plugins", OpenCodePluginName+".js")
	executable := filepath.Join(home, "phase")
	if err := os.WriteFile(executable, []byte("phase"), 0o700); err != nil {
		t.Fatal(err)
	}
	installation, err := InstallOpenCodePlugin(pluginPath, executable, filepath.Join(home, ".phase", "ai", "env.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := UninstallOpenCodePlugin(pluginPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Fatalf("owned plugin remains after uninstall: %v", err)
	}
	if _, err := os.Stat(installation.ExecutablePath); err != nil {
		t.Fatalf("shared helper was removed with one adapter: %v", err)
	}
}

func TestInstalledOpenCodePluginExportsOneDefaultDefinition(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test imports the plugin with a POSIX node invocation")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable")
	}
	home := t.TempDir()
	isolateHarnessHome(t, home)
	pluginPath := filepath.Join(home, ".config", "opencode", "plugins", OpenCodePluginName+".js")
	if _, err := InstallOpenCodePlugin(pluginPath, filepath.Join(home, "phase-hook-v1"), filepath.Join(home, ".phase", "ai", "env.json")); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(home, "probe.mjs")
	script := "import { pathToFileURL } from 'node:url';\n" +
		"const mod = await import(pathToFileURL(" + strconv.Quote(pluginPath) + ").href);\n" +
		"const keys = Object.keys(mod).sort();\n" +
		"if (keys.length !== 1 || keys[0] !== 'default') throw new Error('exports: ' + keys.join(','));\n" +
		"if (mod.default.id !== 'phase-ai-bootstrap' || typeof mod.default.setup !== 'function' || typeof mod.default.server !== 'function') throw new Error('bad default definition: ' + JSON.stringify(Object.keys(mod.default)));\n"
	if err := os.WriteFile(probe, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(node, probe).CombinedOutput(); err != nil {
		t.Fatalf("OpenCode plugin module shape: %v\n%s", err, output)
	}
}

func TestDefaultOpenCodePluginPathUsesDotConfigOnEveryPlatform(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("OPENCODE_CONFIG_DIR", "")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	path, err := DefaultOpenCodePluginPath()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".config", "opencode", "plugins", OpenCodePluginName+".js"); path != want {
		t.Fatalf("plugin path = %s, want %s", path, want)
	}
}

func TestOpenCodePathsFollowItsConfigDirectory(t *testing.T) {
	root := t.TempDir()
	isolateHarnessHome(t, filepath.Join(root, "home"))
	check := func(want string) {
		t.Helper()
		if path, err := DefaultOpenCodePluginPath(); err != nil || path != filepath.Join(want, "plugins", OpenCodePluginName+".js") {
			t.Fatalf("plugin path = %q, %v; want it under %s", path, err, want)
		}
		for _, targets := range [][]SkillTarget{SkillTargets()} {
			for _, target := range targets {
				if target.ID == HarnessOpenCode && filepath.Dir(filepath.Dir(filepath.Dir(target.Path))) != want {
					t.Fatalf("skill path = %q, want it under %s", target.Path, want)
				}
			}
		}
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "xdg"))
	t.Setenv("OPENCODE_CONFIG_DIR", "")
	check(filepath.Join(root, "xdg", "opencode"))
	t.Setenv("OPENCODE_CONFIG_DIR", filepath.Join(root, "override"))
	check(filepath.Join(root, "override"))
}
