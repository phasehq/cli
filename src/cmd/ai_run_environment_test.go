package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/aiproxy"
	"github.com/phasehq/cli/pkg/ai"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
	"github.com/spf13/cobra"
)

// claudeLoaderV1 is the line builds before this one wrote into CLAUDE_ENV_FILE.
func claudeLoaderV1(environmentPath string) string {
	quoted := ai.QuotePOSIXShell(environmentPath)
	return "# phase-ai-env-loader v1\n" +
		`if { [ "${PHASE_AI_ENABLED:-}" != 1 ] || [ -n "${PHASE_AI_HOOK_RUNTIME:-}" ]; } && [ -r ` + quoted + ` ]; then . ` + quoted + `; fi` + "\n"
}

// testRunEnvironment publishes a run's file that differs from the hook
// daemon's testRuntimeEnvironmentPlan in its proxy and its decoy.
func testRunEnvironment(t *testing.T) *runEnvironment {
	t.Helper()
	run := &runEnvironment{directory: t.TempDir()}
	plan := testRuntimeEnvironmentPlan()
	plan.Set["HTTPS_PROXY"], plan.Set["https_proxy"] = "http://phase:run-capability@127.0.0.1:9600", "http://phase:run-capability@127.0.0.1:9600"
	plan.Set["AWS_ACCESS_KEY_ID"] = "AKIARUNDECOY"
	plan.Set[phaseproxy.RunEnvironmentKey] = run.path()
	if err := run.publish(plan); err != nil {
		t.Fatal(err)
	}
	return run
}

const (
	daemonSourced = "http://phase:capability@127.0.0.1:9543|AKIADECOY|1|0"
	runSourced    = "http://phase:run-capability@127.0.0.1:9600|AKIARUNDECOY|1|0"
)

// The loader line, run by a real shell. A session that names its run's file
// gets that file and nothing else, whatever else it inherited; a path that
// cannot be read is a silent no-op, never a reason to load the daemon's file.
// A session that names no file is treated exactly as the line before this one
// treated it.
func TestClaudeLoaderSourcesTheRunsFileWhenTheSessionNamesOne(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	daemon := t.TempDir()
	if err := writeRuntimeEnvironment(daemon, os.Getpid(), "generation-one", time.Now().UTC(), testRuntimeEnvironmentPlan(), nil, true); err != nil {
		t.Fatal(err)
	}
	run := testRunEnvironment(t)
	loaderPath := filepath.Join(t.TempDir(), "claude.env")
	if err := installClaudeEnvironmentLoader(loaderPath, runtimeEnvironmentPath(daemon)); err != nil {
		t.Fatal(err)
	}
	if content, _ := os.ReadFile(loaderPath); !strings.HasPrefix(string(content), "# phase-ai-env-loader v2\n") || strings.Contains(string(content), run.path()) {
		t.Fatalf("loader:\n%s", content)
	}
	named := phaseproxy.RunEnvironmentKey + "=" + run.path()
	unreadable := filepath.Join(t.TempDir(), "env.sh")
	if err := os.WriteFile(unreadable, []byte("export AWS_ACCESS_KEY_ID=never\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		environment []string
		want        string
	}{
		"a session of the run":                   {[]string{named, "PHASE_AI_ENABLED=1"}, runSourced},
		"the variable alone":                     {[]string{named}, runSourced},
		"with the daemon's marker inherited too": {[]string{named, "PHASE_AI_ENABLED=1", hookRuntimeMarker + "=stale"}, runSourced},
		"a run that has ended":                   {[]string{phaseproxy.RunEnvironmentKey + "=/nonexistent/run/env.sh", "PHASE_AI_ENABLED=1"}, "||1|0"},
		"a path that is gone, nothing inherited": {[]string{phaseproxy.RunEnvironmentKey + "=/nonexistent/run/env.sh"}, "|||0"},
		"a file this user cannot read":           {[]string{phaseproxy.RunEnvironmentKey + "=" + unreadable}, "|||0"},
		"a directory":                            {[]string{phaseproxy.RunEnvironmentKey + "=" + run.directory}, "|||0"},
		"no variable":                            {nil, daemonSourced},
		"no variable, an empty one":              {[]string{phaseproxy.RunEnvironmentKey + "="}, daemonSourced},
		"no variable, inherited from a launcher": {[]string{"PHASE_AI_ENABLED=1"}, "||1|0"},
		"no variable, copied from the daemon":    {[]string{"PHASE_AI_ENABLED=1", hookRuntimeMarker + "=stale"}, daemonSourced},
		"no variable, the marker alone":          {[]string{hookRuntimeMarker + "=stale"}, daemonSourced},
		"no variable, another value of the flag": {[]string{"PHASE_AI_ENABLED=0"}, "http://phase:capability@127.0.0.1:9543|AKIADECOY|1|0"},
	} {
		if os.Geteuid() == 0 && strings.Contains(name, "cannot read") {
			continue // root reads every file
		}
		if got := sourceRuntimeEnvironment(t, loaderPath, test.environment...); got != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}

	// Without the variable this line and the one before it do the same.
	legacyPath := filepath.Join(t.TempDir(), "claude.env")
	if err := os.WriteFile(legacyPath, []byte(claudeLoaderV1(runtimeEnvironmentPath(daemon))), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, environment := range [][]string{
		nil, {"PHASE_AI_ENABLED=1"}, {"PHASE_AI_ENABLED=1", hookRuntimeMarker + "=stale"}, {hookRuntimeMarker + "=stale"}, {"PHASE_AI_ENABLED=0"},
	} {
		if before, now := sourceRuntimeEnvironment(t, legacyPath, environment...), sourceRuntimeEnvironment(t, loaderPath, environment...); before != now {
			t.Errorf("with %v the earlier line gave %q and this one gives %q", environment, before, now)
		}
	}
	// The daemon's file gone: both do nothing.
	if err := os.Remove(runtimeEnvironmentPath(daemon)); err != nil {
		t.Fatal(err)
	}
	if got := sourceRuntimeEnvironment(t, loaderPath); got != "|||0" {
		t.Errorf("no daemon file: got %q", got)
	}
	if got := sourceRuntimeEnvironment(t, loaderPath, named, "PHASE_AI_ENABLED=1"); got != runSourced {
		t.Errorf("no daemon file, a session of the run: got %q", got)
	}
}

// A CLAUDE_ENV_FILE that an earlier build wrote its line into gets this
// build's line once, after it, and then behaves as this build's.
func TestClaudeLoaderInstalledOverTheEarlierLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	daemon := t.TempDir()
	if err := writeRuntimeEnvironment(daemon, os.Getpid(), "generation-one", time.Now().UTC(), testRuntimeEnvironmentPlan(), nil, true); err != nil {
		t.Fatal(err)
	}
	run := testRunEnvironment(t)
	loaderPath := filepath.Join(t.TempDir(), "claude.env")
	earlier := "export FOO=bar\n" + claudeLoaderV1(runtimeEnvironmentPath(daemon))
	if err := os.WriteFile(loaderPath, []byte(earlier), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := installClaudeEnvironmentLoader(loaderPath, runtimeEnvironmentPath(daemon)); err != nil {
			t.Fatal(err)
		}
	}
	content, err := os.ReadFile(loaderPath)
	if err != nil || string(content) != earlier+claudeEnvironmentLoaderSnippet(runtimeEnvironmentPath(daemon)) {
		t.Fatalf("err %v, loader:\n%s", err, content)
	}
	named := phaseproxy.RunEnvironmentKey + "=" + run.path()
	for name, test := range map[string]struct {
		environment []string
		want        string
	}{
		"a session of the run":                   {[]string{named, "PHASE_AI_ENABLED=1"}, runSourced},
		"a run that has ended":                   {[]string{phaseproxy.RunEnvironmentKey + "=/nonexistent/run/env.sh", "PHASE_AI_ENABLED=1"}, "||1|0"},
		"no variable":                            {nil, daemonSourced},
		"no variable, inherited from a launcher": {[]string{"PHASE_AI_ENABLED=1"}, "||1|0"},
		"no variable, copied from the daemon":    {[]string{"PHASE_AI_ENABLED=1", hookRuntimeMarker + "=stale"}, daemonSourced},
	} {
		if got := sourceRuntimeEnvironment(t, loaderPath, test.environment...); got != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

// A run's file is its own: owner-only in an owner-only folder of that run,
// written with the daemon's renderer, and never tagged as the daemon's.
func TestRunEnvironmentIsOwnerOnlyAndNeverTheDaemons(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	run, err := newRunEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	name := runEnvironmentName.FindStringSubmatch(filepath.Base(run.directory))
	if name == nil || name[1] != strconv.Itoa(os.Getpid()) || filepath.Dir(run.directory) != filepath.Join(directory, runEnvironmentDirectory) {
		t.Fatalf("the run's folder is %q", run.directory)
	}
	other, err := newRunEnvironment()
	if err != nil || other.directory == run.directory {
		t.Fatalf("two runs share the folder %q (err %v)", run.directory, err)
	}
	plan := testRuntimeEnvironmentPlan()
	plan.Set[phaseproxy.RunEnvironmentKey] = run.path()
	// A plan can never carry the daemon's marker; one that did would lose it here.
	plan.Set[hookRuntimeMarker] = hookRuntimeMarkerValue(plan.Set["HTTPS_PROXY"])
	if err := run.publish(plan); err != nil {
		t.Fatal(err)
	}
	if _, kept := plan.Set[hookRuntimeMarker]; !kept {
		t.Fatal("publishing changed the caller's plan")
	}
	content, err := os.ReadFile(run.path())
	if err != nil {
		t.Fatal(err)
	}
	expected := testRuntimeEnvironmentPlan()
	expected.Set[phaseproxy.RunEnvironmentKey] = run.path()
	rendered, err := renderRuntimeEnvironment(os.Getpid(), expected, true)
	if err != nil || string(content) != rendered || strings.Contains(string(content), hookRuntimeMarker) {
		t.Fatalf("err %v, the run's file:\n%s", err, content)
	}
	var twin runtimeEnvironmentJSON
	if err := readOwnerOnlyJSON(runtimeEnvironmentJSONPath(run.directory), &twin); err != nil || twin.PID != os.Getpid() || !twin.ProxyLive ||
		twin.Set["AWS_ACCESS_KEY_ID"] != "AKIADECOY" || twin.Proxy[phaseproxy.RunEnvironmentKey] != run.path() || twin.Proxy[hookRuntimeMarker] != "" || twin.Set[hookRuntimeMarker] != "" {
		t.Fatalf("the run's JSON file: %+v err %v", twin, err)
	}
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{
			filepath.Dir(run.directory): 0o700, run.directory: 0o700, run.path(): 0o600, runtimeEnvironmentJSONPath(run.directory): 0o600,
		} {
			if info, err := os.Lstat(path); err != nil {
				t.Fatal(err)
			} else if info.Mode().Perm() != mode {
				t.Fatalf("%s has mode %v, want %v", path, info.Mode().Perm(), mode)
			}
		}
	}
	for _, path := range []string{runtimeEnvironmentPath(directory), runtimeEnvironmentJSONPath(directory), runtimeEnvironmentStatusPath(directory)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the run wrote the hook daemon's %s", filepath.Base(path))
		}
	}
	run.remove()
	if _, err := os.Lstat(run.directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the run left its folder behind: %v", err)
	}
	if _, err := os.Lstat(other.directory); err != nil {
		t.Fatalf("one run removed another's folder: %v", err)
	}
}

// A run that was killed leaves its folder behind; the sweep removes it once
// the run's process is gone. A live run's folder, and anything in the run
// folder that is not a run's, stays.
func TestSweepRemovesTheFoldersOfRunsThatAreGone(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	const deadPID = 1 << 30
	runs := filepath.Join(directory, runEnvironmentDirectory)
	dead := filepath.Join(runs, strconv.Itoa(deadPID)+"-0123456789abcdef")
	live := filepath.Join(runs, strconv.Itoa(os.Getpid())+"-0123456789abcdef")
	unknown := filepath.Join(runs, "notes")
	kept := filepath.Join(runs, strconv.Itoa(deadPID)+"-fedcba9876543210")
	for _, folder := range []string{dead, live, unknown, kept} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{
		filepath.Join(dead, runtimeEnvironmentFile), filepath.Join(dead, runtimeEnvironmentJSONFile), filepath.Join(dead, ".phase-runtime-123"),
		filepath.Join(live, runtimeEnvironmentFile), filepath.Join(unknown, runtimeEnvironmentFile),
		filepath.Join(kept, runtimeEnvironmentFile), filepath.Join(kept, "something-else"),
	} {
		if err := os.WriteFile(path, []byte("export X=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		// A link with a run's name is never followed.
		if err := os.Symlink(unknown, filepath.Join(runs, strconv.Itoa(deadPID)+"-aaaaaaaaaaaaaaaa")); err != nil {
			t.Fatal(err)
		}
	}
	if err := sweepAIDirectory(directory, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dead); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the folder of a run that is gone was kept: %v", err)
	}
	for _, path := range []string{
		filepath.Join(live, runtimeEnvironmentFile), filepath.Join(unknown, runtimeEnvironmentFile),
		// A folder that holds something no run writes loses only the run's own files.
		filepath.Join(kept, "something-else"),
	} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("the sweep removed %s: %v", path, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(kept, runtimeEnvironmentFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file of a run that is gone was kept: %v", err)
	}

	// With every run gone the run folder itself goes too.
	empty := withHookRuntimeDirectory(t)
	if err := os.MkdirAll(filepath.Join(empty, runEnvironmentDirectory, strconv.Itoa(deadPID)+"-0123456789abcdef"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sweepAIDirectory(empty, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(empty, runEnvironmentDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the empty run folder was kept: %v", err)
	}
}

// Claude Code started by a run that names its file: the session's hook starts
// no second runtime, and gives the session the loader so its commands follow
// the run's file. A later prompt repairs a loader that went missing.
func TestClaudeHookGivesASessionOfARunTheLoader(t *testing.T) {
	withHookTestConfig(t, true)
	directory := withHookRuntimeDirectory(t)
	t.Setenv("PHASE_AI_ENABLED", "1")
	t.Setenv("HTTPS_PROXY", "http://phase:run-capability@127.0.0.1:9600")
	t.Setenv(hookRuntimeMarker, "")
	t.Setenv(phaseproxy.RunEnvironmentKey, filepath.Join(directory, runEnvironmentDirectory, "4242-0123456789abcdef", runtimeEnvironmentFile))
	loaderPath := filepath.Join(t.TempDir(), "claude.env")
	t.Setenv("CLAUDE_ENV_FILE", loaderPath)
	originalEnsure := hookEnsureRuntime
	t.Cleanup(func() { hookEnsureRuntime = originalEnsure })
	var ensureCalls atomic.Int32
	hookEnsureRuntime = func(context.Context) (phaseproxy.ProcessEnvironmentPlan, error) {
		ensureCalls.Add(1)
		return phaseproxy.ProcessEnvironmentPlan{}, nil
	}
	command := &cobra.Command{}
	setClaudeHookInput(command, "SessionStart")
	var output bytes.Buffer
	command.SetOut(&output)
	if err := runAIClaudeHook(command, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "inherited from phase ai run") {
		t.Fatalf("SessionStart context = %s", output.String())
	}
	want := claudeEnvironmentLoaderSnippet(runtimeEnvironmentPath(directory))
	if loader, err := os.ReadFile(loaderPath); err != nil || string(loader) != want {
		t.Fatalf("SessionStart did not install the loader: %q err=%v", loader, err)
	}
	if err := os.Remove(loaderPath); err != nil {
		t.Fatal(err)
	}
	command = &cobra.Command{}
	setClaudeHookInput(command, "UserPromptSubmit")
	output.Reset()
	command.SetOut(&output)
	if err := runAIClaudeEvent(command, []string{"heartbeat"}); err != nil || output.Len() != 0 {
		t.Fatalf("heartbeat: output %q err %v", output.String(), err)
	}
	if loader, err := os.ReadFile(loaderPath); err != nil || string(loader) != want {
		t.Fatalf("the heartbeat did not repair the loader: %q err=%v", loader, err)
	}
	if ensureCalls.Load() != 0 {
		t.Fatalf("a session of a run started a second runtime: %d calls", ensureCalls.Load())
	}
}

// inheritedSessionProxy stands in for the proxy of the session a command runs
// in. It answers the manifest with what answer returns, and counts the asks.
func inheritedSessionProxy(t *testing.T, answer func(w http.ResponseWriter, proxyURL string, asked int32)) (string, *atomic.Int32) {
	t.Helper()
	var asked atomic.Int32
	var proxyURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") == "" || r.URL.Path != phaseproxy.ManifestPath {
			t.Errorf("the command asked its proxy for %s (authenticated: %t)", r.URL.Path, r.Header.Get("Proxy-Authorization") != "")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		answer(w, proxyURL, asked.Add(1))
	}))
	t.Cleanup(server.Close)
	parsed, _ := url.Parse(server.URL)
	parsed.User = url.UserPassword("phase", "test-capability")
	proxyURL = parsed.String()
	return proxyURL, &asked
}

func writeCurrentPlan(w http.ResponseWriter, proxyURL string) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"schemaVersion": 1,
		"processEnvironment": phaseproxy.ProcessEnvironmentPlan{Set: map[string]string{
			"PHASE_AI_ENABLED": "1", "PHASE_AI_RESERVED_ENV": "GITHUB_TOKEN", "HTTP_PROXY": proxyURL, "http_proxy": proxyURL,
			"HTTPS_PROXY": proxyURL, "https_proxy": proxyURL, "GITHUB_TOKEN": "decoy-added-later",
		}, Unset: []string{"GH_ENTERPRISE_TOKEN"}},
	})
}

// phase ai exec inside a session runs its command with what the session's
// proxy holds now, on top of what the command inherited: a Connection added
// after the tool started is there, with no --connection.
func TestInheritedExecGivesTheCommandTheProxysCurrentEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX child to inspect its environment")
	}
	proxyURL, asked := inheritedSessionProxy(t, func(w http.ResponseWriter, proxyURL string, _ int32) { writeCurrentPlan(w, proxyURL) })
	t.Setenv("HTTPS_PROXY", proxyURL)
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_ENTERPRISE_TOKEN", "ambient")
	t.Setenv("KEPT", "inherited")
	command := &cobra.Command{}
	command.SetContext(t.Context())
	command.Flags().String("connection", "", "")
	if err := runAIExecInheritedCommand(command, []string{"/bin/sh", "-c",
		`test "$GITHUB_TOKEN" = decoy-added-later && test -z "${GH_ENTERPRISE_TOKEN:-}" && test "$KEPT" = inherited && test "$PHASE_AI_RESERVED_ENV" = GITHUB_TOKEN && test "$HTTPS_PROXY" = "$1"`, "sh", proxyURL}); err != nil {
		t.Fatalf("the command did not get the current environment: %v", err)
	}
	if asked.Load() != 1 {
		t.Fatalf("the proxy was asked %d times", asked.Load())
	}
	if os.Getenv("GITHUB_TOKEN") != "" || os.Getenv("GH_ENTERPRISE_TOKEN") != "ambient" {
		t.Fatal("the command's environment was applied to this process")
	}
}

// When the proxy cannot say what it holds, the command runs with what it
// inherited, as it always did: this never fails a command that worked.
func TestInheritedExecFallsBackToTheInheritedEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX child to inspect its environment")
	}
	inherited := []string{"/bin/sh", "-c", `test "$GITHUB_TOKEN" = started-with && test "$GH_ENTERPRISE_TOKEN" = ambient`}
	t.Setenv("GITHUB_TOKEN", "started-with")
	t.Setenv("GH_ENTERPRISE_TOKEN", "ambient")
	t.Setenv("HTTP_PROXY", "")
	run := func(t *testing.T) error {
		t.Helper()
		command := &cobra.Command{}
		command.SetContext(t.Context())
		command.Flags().String("connection", "", "")
		var stderr bytes.Buffer
		command.SetErr(&stderr)
		err := runAIExecInheritedCommand(command, inherited)
		if stderr.Len() != 0 {
			t.Fatalf("the fallback said %q", stderr.String())
		}
		return err
	}
	for name, answer := range map[string]func(w http.ResponseWriter, proxyURL string, asked int32){
		"the Console cannot be reached": func(w http.ResponseWriter, _ string, _ int32) {
			w.Header().Set("X-Phase-Error-Code", "agent_manifest_refresh_failed")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":{"code":"agent_manifest_refresh_failed","message":"The Phase Agent manifest request was rejected.","retryable":false,"details":{}}}`))
		},
		"an answer that is not a plan": func(w http.ResponseWriter, _ string, _ int32) { _, _ = w.Write([]byte("<html>")) },
		"a plan for another proxy": func(w http.ResponseWriter, _ string, _ int32) {
			writeCurrentPlan(w, "http://phase:other@127.0.0.1:9")
		},
	} {
		t.Run(name, func(t *testing.T) {
			proxyURL, asked := inheritedSessionProxy(t, answer)
			t.Setenv("HTTPS_PROXY", proxyURL)
			if err := run(t); err != nil {
				t.Fatalf("the command failed: %v", err)
			}
			if asked.Load() != 1 {
				t.Fatalf("the proxy was asked %d times", asked.Load())
			}
		})
	}
	t.Run("no proxy answers", func(t *testing.T) {
		t.Setenv("HTTPS_PROXY", "http://phase:test-capability@127.0.0.1:9")
		if err := run(t); err != nil {
			t.Fatalf("the command failed: %v", err)
		}
	})
	// A named Connection still needs the proxy's word, as before.
	t.Run("a named Connection", func(t *testing.T) {
		t.Setenv("HTTPS_PROXY", "http://phase:test-capability@127.0.0.1:9")
		command := &cobra.Command{}
		command.SetContext(t.Context())
		command.Flags().String("connection", "connection-github", "")
		if err := runAIExecInheritedCommand(command, inherited); err == nil || err.Error() != "Phase AI inherited environment is unavailable" {
			t.Fatalf("error = %v", err)
		}
	})
}

// Asking the proxy for its environment makes it fetch its config. A config
// that changes what its processes are given starts the proxy again, and the
// proxy says so: the command waits that out and gets the new environment.
func TestInheritedExecWaitsForAProxyThatIsStartingAgain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX child to inspect its environment")
	}
	originalPoll, originalWait := hookPollInterval, inheritedPlanWait
	hookPollInterval, inheritedPlanWait = 5*time.Millisecond, 5*time.Second
	t.Cleanup(func() { hookPollInterval, inheritedPlanWait = originalPoll, originalWait })
	refreshing := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "1")
		w.Header().Set("X-Phase-Error-Code", aiproxy.ManifestRefreshRequiredCode)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"` + aiproxy.ManifestRefreshRequiredCode + `","message":"The Phase AI session is refreshing.","retryable":true,"details":{}}}`))
	}
	proxyURL, asked := inheritedSessionProxy(t, func(w http.ResponseWriter, proxyURL string, asked int32) {
		if asked < 3 {
			refreshing(w)
			return
		}
		writeCurrentPlan(w, proxyURL)
	})
	t.Setenv("HTTPS_PROXY", proxyURL)
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("GITHUB_TOKEN", "")
	command := &cobra.Command{}
	command.SetContext(t.Context())
	command.Flags().String("connection", "", "")
	if err := runAIExecInheritedCommand(command, []string{"/bin/sh", "-c", `test "$GITHUB_TOKEN" = decoy-added-later`}); err != nil {
		t.Fatalf("the command did not get the environment of the proxy's next start: %v", err)
	}
	if asked.Load() != 3 {
		t.Fatalf("the proxy was asked %d times", asked.Load())
	}

	// A proxy that never comes back: the command runs with what it inherited.
	inheritedPlanWait = 30 * time.Millisecond
	t.Setenv("GITHUB_TOKEN", "started-with")
	stuck, _ := inheritedSessionProxy(t, func(w http.ResponseWriter, _ string, _ int32) { refreshing(w) })
	t.Setenv("HTTPS_PROXY", stuck)
	if err := runAIExecInheritedCommand(command, []string{"/bin/sh", "-c", `test "$GITHUB_TOKEN" = started-with`}); err != nil {
		t.Fatalf("the command failed: %v", err)
	}
}
