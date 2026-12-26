package cmd

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/agentapi/providerrulestest"
	"github.com/phasehq/cli/internal/aiproxy"
	"github.com/phasehq/cli/internal/airuntime"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

const (
	runTestReportsDecoy = "sk-phx-decoy-reports-0123456789abc"
	runTestReportsLive  = "sk-live-reports-0123456789abcdefg"
	runTestGitHubDecoy  = "ghp_phx_decoy_01234567890123456789012345678901"
	runTestGitHubLive   = "ghp_live_proxy_only_012345678901234567890123"
)

// runUnderTest is a phase ai run without its command line: the runtime against
// a Console the test controls, the real proxy engine, the run's own
// environment file, and a stand-in for the AI tool that stays alive until the
// test ends it.
type runUnderTest struct {
	t       *testing.T
	aiDir   string
	console *httptest.Server
	// published is what the Console sends as the Workflow's config.
	published atomic.Pointer[publishedConfig]
	// startAnswer is the HTTP status the Console answers a proxy that is
	// starting with; 0 sends the config. A running proxy's refresh always
	// gets the config. refusedStarts counts the answers that were not it.
	startAnswer   atomic.Int32
	refusedStarts atomic.Int32
	// reports and github are the services behind the two Connections, with the
	// Authorization header each last received.
	reports, github         *httptest.Server
	reportsSeen, githubSeen atomic.Value
	engine                  *aiproxy.Engine
	starts                  chan aiproxy.Endpoints
	done                    chan error
	startedFile, stopFile   string
	caDirectory             string
}

type publishedConfig struct {
	generation  int
	connections []any
}

// standIn is what the stand-in command wrote when it started: its PID and the
// environment it was started with.
type standIn struct {
	pid                      int
	runFile, reports, gitHub string
}

// startRunUnderTest starts a run whose Workflow has the reports Connection.
// configure may change the engine before anything is started.
func startRunUnderTest(t *testing.T, configure ...func(*aiproxy.Engine)) *runUnderTest {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in command is a POSIX shell")
	}
	run := &runUnderTest{t: t, aiDir: withHookRuntimeDirectory(t), starts: make(chan aiproxy.Endpoints, 16), done: make(chan error, 1), caDirectory: t.TempDir()}
	service := func(seen *atomic.Value, accept string) *httptest.Server {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen.Store(r.Header.Get("Authorization"))
			if r.Header.Get("Authorization") != accept {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"message":"Bad credentials"}`)
				return
			}
			_, _ = io.WriteString(w, "ok")
		}))
		t.Cleanup(server.Close)
		return server
	}
	run.reports = service(&run.reportsSeen, "Bearer "+runTestReportsLive)
	run.github = service(&run.githubSeen, "Bearer "+runTestGitHubLive)
	run.console = httptest.NewServer(http.HandlerFunc(run.serveConsole))
	t.Cleanup(run.console.Close)
	run.publish(1, run.reportsConnection())

	client, err := agentapi.NewClient(run.console.URL, "pss_user:v1:"+strings.Repeat("a", 64)+":"+strings.Repeat("b", 64)+":"+strings.Repeat("c", 64)+":"+strings.Repeat("d", 64), run.console.Client())
	if err != nil {
		t.Fatal(err)
	}
	runtimeInstance := &airuntime.Runtime{
		Client: client, WorkflowID: "workflow-test", HarnessLabel: "stand-in",
		CAStore: phaseproxy.CAStore{Directory: run.caDirectory, Keyring: &memoryKeystore{values: map[string]string{}}},
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	run.engine = aiproxy.New()
	run.engine.ListenAddress = address
	run.engine.RefreshInterval = 30 * time.Millisecond
	run.engine.RestartBackoff = 10 * time.Millisecond
	run.engine.EventFlushInterval = 20 * time.Millisecond
	run.engine.EventSpoolDirectory = t.TempDir()
	run.engine.Transport = run.reports.Client().Transport
	run.engine.Stdout, run.engine.Stderr = io.Discard, io.Discard
	run.engine.OnStarted = func(endpoints aiproxy.Endpoints) { run.starts <- endpoints }
	for _, change := range configure {
		change(run.engine)
	}

	scratch := t.TempDir()
	run.startedFile, run.stopFile = filepath.Join(scratch, "started"), filepath.Join(scratch, "stop")
	// The stand-in says what it was started with, then waits to be told the
	// code to exit with.
	command := []string{"/bin/sh", "-c", `printf '%s\n' "$$" "${` + phaseproxy.RunEnvironmentKey + `:-}" "${REPORTS_API_KEY:-}" "${GITHUB_TOKEN:-}" > "$1.tmp" && mv "$1.tmp" "$1"
while [ ! -f "$2" ]; do sleep 0.05; done
exit "$(cat "$2")"`, "stand-in", run.startedFile, run.stopFile}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		run.done <- runAIRuntimeChild(ctx, runtimeInstance, run.engine, aiRuntimeHarnessChild, command)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-run.done:
		case <-time.After(15 * time.Second):
			t.Error("the run did not end with its test")
		}
	})
	return run
}

func (r *runUnderTest) serveConsole(w http.ResponseWriter, request *http.Request) {
	switch {
	case strings.HasSuffix(request.URL.Path, "/runtime/events/"):
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"schemaVersion":1,"accepted":1,"duplicates":0}`)
	case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/runtime/config/"):
		var envelope agentapi.RuntimeEnvelope
		if err := json.NewDecoder(request.Body).Decode(&envelope); err != nil {
			r.t.Errorf("decode the config call: %v", err)
		}
		if status := int(r.startAnswer.Load()); status != 0 && !envelope.Refresh {
			r.refusedStarts.Add(1)
			w.WriteHeader(status)
			if status == http.StatusUnauthorized {
				_, _ = io.WriteString(w, `{"error":{"code":"agent_access_revoked","message":"The Agent is disabled.","retryable":false,"details":{}}}`)
			} else {
				_, _ = io.WriteString(w, `{"error":{"code":"unavailable","message":"unavailable","retryable":true,"details":{}}}`)
			}
			return
		}
		published := r.published.Load()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schemaVersion": 1, "run": envelope.Run, "configGeneration": published.generation,
			"configEnv": map[string]string{}, "connections": published.connections,
			"organisation": map[string]string{"id": "org-1"}, "principal": map[string]string{"type": "user", "id": "member-1"},
		})
	case request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/registry/"):
		// The preset list a refusal's advice is built from. This Console has none.
		w.WriteHeader(http.StatusNotFound)
	default:
		r.t.Errorf("the run called %s %s", request.Method, request.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (r *runUnderTest) publish(generation int, connections ...any) {
	r.published.Store(&publishedConfig{generation: generation, connections: connections})
}

func (r *runUnderTest) hostPort(server *httptest.Server) (string, int) {
	parsed, _ := url.Parse(server.URL)
	host, rawPort, _ := net.SplitHostPort(parsed.Host)
	port, _ := strconv.Atoi(rawPort)
	return host, port
}

// reportsConnection is a custom HTTP Connection that exports REPORTS_API_KEY.
func (r *runUnderTest) reportsConnection() map[string]any {
	host, port := r.hostPort(r.reports)
	return map[string]any{
		"grantId": "grant-reports", "connectionId": "connection-reports", "connectionName": "Reports API",
		"credentialId": "connection-reports", "credentialName": "Reports API", "credentialProvider": "http",
		"credentialRevision": "1", "materialGeneration": "1.1", "serviceType": "http", "protocol": "http",
		"hosts":            []any{map[string]any{"match": "exact", "value": host, "port": port}},
		"connectionConfig": map[string]any{"specVersion": 1, "preset": "bearer"}, "configEnv": map[string]string{},
		"injections": []any{map[string]any{
			"action": "set_header", "name": "Authorization", "valueFormat": "Bearer {value}",
			"valueFrom": map[string]any{"source": "credential", "field": "token"}, "whenAbsent": "attach",
		}},
		"identifiers": map[string]string{}, "decoyMaterial": map[string]string{"token": runTestReportsDecoy},
		"agentEnv":            map[string]string{"REPORTS_API_KEY": runTestReportsDecoy},
		"environmentBindings": []any{map[string]any{"name": "REPORTS_API_KEY", "action": "set", "source": "decoy", "sourceField": "token", "sensitive": true, "systemManaged": false}},
		"secretMaterial":      map[string]string{"token": runTestReportsLive},
		"authorization":       map[string]any{"version": 1, "mode": "connection", "accessMode": "allow", "state": "allowed"},
	}
}

// gitHubConnection is a packaged Connection that exports GITHUB_TOKEN: the
// kind a member's approval adds to a Workflow while its tool runs.
func (r *runUnderTest) gitHubConnection() map[string]any {
	host, port := r.hostPort(r.github)
	connection := map[string]any{
		"grantId": "grant-github", "connectionId": "connection-github", "connectionName": "GitHub",
		"credentialId": "credential-github", "credentialName": "GitHub token", "credentialProvider": "github",
		"credentialRevision": "credential-v1", "serviceType": "github", "protocol": "http",
		"hosts":       []any{map[string]any{"match": "exact", "value": host, "port": port}},
		"injection":   map[string]any{"action": "set_header", "name": "Authorization", "valueFormat": "Bearer {value}", "valueFrom": map[string]any{"source": "credential", "field": "access_token"}},
		"identifiers": map[string]string{}, "decoyMaterial": map[string]string{"access_token": runTestGitHubDecoy},
		"configEnv": map[string]string{}, "agentEnv": map[string]string{"GITHUB_TOKEN": runTestGitHubDecoy},
		"environmentBindings": []any{map[string]any{"name": "GITHUB_TOKEN", "action": "set", "source": "decoy", "sourceField": "access_token", "sensitive": true, "systemManaged": true}},
		"secretMaterial":      map[string]string{"access_token": runTestGitHubLive},
		"authorization":       map[string]any{"version": 1, "mode": "connection", "accessMode": "allow", "state": "allowed"},
	}
	var rules map[string]json.RawMessage
	if err := json.Unmarshal(providerrulestest.Raw("github"), &rules); err != nil {
		r.t.Fatal(err)
	}
	for name, value := range rules {
		connection[name] = value
	}
	return connection
}

// nextStart waits for the proxy to start, or start again.
func (r *runUnderTest) nextStart() aiproxy.Endpoints {
	r.t.Helper()
	select {
	case endpoints := <-r.starts:
		return endpoints
	case err := <-r.done:
		r.done <- err
		r.t.Fatalf("the run ended before its proxy started: %v", err)
	case <-time.After(15 * time.Second):
		r.t.Fatal("the proxy did not start")
	}
	return aiproxy.Endpoints{}
}

// standIn reads what the stand-in command wrote when it started.
func (r *runUnderTest) standIn() standIn {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if payload, err := os.ReadFile(r.startedFile); err == nil {
			lines := strings.Split(string(payload), "\n")
			if pid, err := strconv.Atoi(lines[0]); err == nil && len(lines) == 5 {
				return standIn{pid: pid, runFile: lines[1], reports: lines[2], gitHub: lines[3]}
			}
			r.t.Fatalf("the stand-in wrote %q", payload)
		}
		if time.Now().After(deadline) {
			r.t.Fatal("the stand-in command did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stillRunning fails the test unless the command the run started is the one
// still running, and the run has not ended.
func (r *runUnderTest) stillRunning(child standIn, after string) {
	r.t.Helper()
	select {
	case err := <-r.done:
		r.done <- err
		r.t.Fatalf("%s ended the run: %v", after, err)
	default:
	}
	if current := r.standIn(); current.pid != child.pid || !processIsAlive(child.pid) {
		r.t.Fatalf("%s: the command is PID %d (alive: %t), it was started as PID %d", after, current.pid, processIsAlive(current.pid), child.pid)
	}
}

// end tells the stand-in to exit with code and returns what the run returned.
func (r *runUnderTest) end(code int) error {
	r.t.Helper()
	if err := os.WriteFile(r.stopFile+".tmp", []byte(strconv.Itoa(code)), 0o600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Rename(r.stopFile+".tmp", r.stopFile); err != nil {
		r.t.Fatal(err)
	}
	return r.wait()
}

func (r *runUnderTest) wait() error {
	r.t.Helper()
	select {
	case err := <-r.done:
		r.done <- err
		return err
	case <-time.After(15 * time.Second):
		r.t.Fatal("the run did not end")
		return nil
	}
}

// client reaches the proxy the way the command's own programs do, with the
// proxy URL of one start. It trusts the Phase CA, and the services' own
// certificate for a host the proxy only relays.
func (r *runUnderTest) client(endpoints aiproxy.Endpoints) *http.Client {
	r.t.Helper()
	roots := x509.NewCertPool()
	certificate, err := os.ReadFile(filepath.Join(r.caDirectory, "ca.pem"))
	if err != nil || !roots.AppendCertsFromPEM(certificate) {
		r.t.Fatalf("read the proxy CA: %v", err)
	}
	roots.AddCert(r.github.Certificate())
	proxyURL, err := url.Parse(endpoints.ProxyURL.Reveal())
	if err != nil {
		r.t.Fatal(err)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
}

// get sends one request through the proxy with a bearer value, as a provider
// tool that read it from its environment would.
func (r *runUnderTest) get(endpoints aiproxy.Endpoints, target, bearer string) (int, string, http.Header) {
	r.t.Helper()
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := r.client(endpoints).Do(request)
	if err != nil {
		r.t.Fatalf("GET %s: %v", target, err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body), response.Header
}

// sourced is what a shell that starts with nothing has after sourcing the
// run's file, as Claude Code's loader does before a command.
type sourced struct{ reports, gitHub, proxy, runFile string }

func (r *runUnderTest) source(file string) sourced {
	r.t.Helper()
	command := exec.Command("/bin/sh", "-c", `. "$1"; printf '%s\n' "${REPORTS_API_KEY:-}" "${GITHUB_TOKEN:-}" "${HTTPS_PROXY:-}" "${`+phaseproxy.RunEnvironmentKey+`:-}"`, "sh", file)
	command.Env = []string{"PATH=/usr/bin:/bin"}
	output, err := command.CombinedOutput()
	if err != nil {
		r.t.Fatalf("source %s: %v\n%s", file, err, output)
	}
	lines := strings.Split(string(output), "\n")
	if len(lines) != 5 {
		r.t.Fatalf("sourcing %s printed %q", file, output)
	}
	return sourced{reports: lines[0], gitHub: lines[1], proxy: lines[2], runFile: lines[3]}
}

// The reported failure: a member approves a Connection while the tool runs.
// The config that adds it changes what the tool's processes are given, which
// used to stop the tool. Now only that start of the proxy ends. The tool keeps
// its PID, the proxy answers again on the same address with the same
// password, the run's file gives a new command the added Connection beside
// the unchanged one, and the proxy serves it. When the Connection is removed
// again the same happens in reverse: the file stops exporting it, and a
// request that still carries its decoy gets no credential from Phase.
func TestRunKeepsItsCommandWhileConnectionsAreAddedAndRemoved(t *testing.T) {
	run := startRunUnderTest(t)
	first := run.nextStart()
	child := run.standIn()

	// The command is started with the first config, and is told its run's file.
	runDirectory := filepath.Dir(child.runFile)
	name := runEnvironmentName.FindStringSubmatch(filepath.Base(runDirectory))
	if name == nil || name[1] != strconv.Itoa(os.Getpid()) || filepath.Dir(runDirectory) != filepath.Join(run.aiDir, runEnvironmentDirectory) || filepath.Base(child.runFile) != runtimeEnvironmentFile {
		t.Fatalf("the command was told its environment is in %q", child.runFile)
	}
	if child.reports != runTestReportsDecoy || child.gitHub != "" {
		t.Fatalf("the command was started with REPORTS_API_KEY=%q GITHUB_TOKEN=%q", child.reports, child.gitHub)
	}
	for path, mode := range map[string]os.FileMode{
		runDirectory: 0o700, child.runFile: 0o600, runtimeEnvironmentJSONPath(runDirectory): 0o600,
	} {
		if info, err := os.Stat(path); err != nil {
			t.Fatal(err)
		} else if info.Mode().Perm() != mode {
			t.Fatalf("%s has mode %v, want %v", path, info.Mode().Perm(), mode)
		}
	}
	if got := run.source(child.runFile); got != (sourced{reports: runTestReportsDecoy, proxy: first.ProxyURL.Reveal(), runFile: child.runFile}) {
		t.Fatalf("the run's file after the first start gives %+v", got)
	}
	if status, _, _ := run.get(first, run.reports.URL+"/monthly", runTestReportsDecoy); status != http.StatusOK || run.reportsSeen.Load() != "Bearer "+runTestReportsLive {
		t.Fatalf("the first Connection: status %d, the service received %q", status, run.reportsSeen.Load())
	}

	// A member approves a second Connection, which exports a variable.
	run.publish(2, run.reportsConnection(), run.gitHubConnection())
	second := run.nextStart()
	run.stillRunning(child, "adding a Connection")
	if second.ProxyAddress != first.ProxyAddress || second.ProxyURL.Reveal() != first.ProxyURL.Reveal() {
		t.Fatal("the proxy came back on another address or with another password")
	}
	// The proxy URL the command was started with still opens the proxy.
	if status, body, _ := run.get(first, phaseproxy.ControlURL+"/v1/status", ""); status != http.StatusOK || !strings.Contains(body, "connection-github") {
		t.Fatalf("status through the first start's proxy URL: %d %s", status, body)
	}
	added := run.source(child.runFile)
	if added != (sourced{reports: runTestReportsDecoy, gitHub: runTestGitHubDecoy, proxy: first.ProxyURL.Reveal(), runFile: child.runFile}) {
		t.Fatalf("the run's file after the Connection was added gives %+v", added)
	}
	var twin runtimeEnvironmentJSON
	if err := readOwnerOnlyJSON(runtimeEnvironmentJSONPath(runDirectory), &twin); err != nil || twin.PID != os.Getpid() || !twin.ProxyLive ||
		twin.Set["GITHUB_TOKEN"] != runTestGitHubDecoy || twin.Set["REPORTS_API_KEY"] != runTestReportsDecoy || twin.Proxy["HTTPS_PROXY"] != first.ProxyURL.Reveal() {
		t.Fatalf("the run's JSON file: %+v err %v", twin, err)
	}
	if status, _, _ := run.get(second, run.github.URL+"/user", runTestGitHubDecoy); status != http.StatusOK || run.githubSeen.Load() != "Bearer "+runTestGitHubLive {
		t.Fatalf("the added Connection: status %d, the service received %q", status, run.githubSeen.Load())
	}
	if status, _, _ := run.get(second, run.reports.URL+"/monthly", runTestReportsDecoy); status != http.StatusOK || run.reportsSeen.Load() != "Bearer "+runTestReportsLive {
		t.Fatalf("the first Connection after the restart: status %d, the service received %q", status, run.reportsSeen.Load())
	}

	// The Connection is removed again, as when its time limit passes.
	run.publish(3, run.reportsConnection())
	third := run.nextStart()
	run.stillRunning(child, "removing a Connection")
	if got := run.source(child.runFile); got != (sourced{reports: runTestReportsDecoy, proxy: first.ProxyURL.Reveal(), runFile: child.runFile}) {
		t.Fatalf("the run's file after the Connection was removed gives %+v", got)
	}
	// A request that still carries the removed Connection's decoy is not given
	// a credential: the proxy holds no Connection for the host, relays the
	// request as it is, and the service refuses the decoy itself.
	status, body, header := run.get(third, run.github.URL+"/user", runTestGitHubDecoy)
	t.Logf("a request with the removed Connection's decoy: HTTP %d %s (X-Phase-Error-Code %q)", status, body, header.Get("X-Phase-Error-Code"))
	if status != http.StatusUnauthorized || body != `{"message":"Bad credentials"}` || header.Get("X-Phase-Error-Code") != "" || run.githubSeen.Load() != "Bearer "+runTestGitHubDecoy {
		t.Fatalf("a request with the removed Connection's decoy: status %d body %s, the service received %q", status, body, run.githubSeen.Load())
	}
	if status, _, _ := run.get(third, run.reports.URL+"/monthly", runTestReportsDecoy); status != http.StatusOK || run.reportsSeen.Load() != "Bearer "+runTestReportsLive {
		t.Fatalf("the remaining Connection: status %d, the service received %q", status, run.reportsSeen.Load())
	}

	// Nothing here is the hook daemon's: its marker and its files stay out of it.
	content, err := os.ReadFile(child.runFile)
	if err != nil || strings.Contains(string(content), hookRuntimeMarker) {
		t.Fatalf("the run's file carries the hook daemon's marker: err %v\n%s", err, content)
	}
	for _, path := range []string{runtimeEnvironmentPath(run.aiDir), runtimeEnvironmentJSONPath(run.aiDir), runtimeEnvironmentStatusPath(run.aiDir)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the run wrote the hook daemon's %s", filepath.Base(path))
		}
	}

	// The command ends by itself; the run ends with it and takes its file away.
	if err := run.end(0); err != nil {
		t.Fatalf("the run returned %v", err)
	}
	if _, err := os.Lstat(runDirectory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the run left its folder behind: %v", err)
	}
}

// With --lockdown the proxy refuses the removed Connection's host itself: the
// tunnel to it is never opened, so nothing reaches the service.
func TestRunInLockdownRefusesARemovedConnectionsHost(t *testing.T) {
	run := startRunUnderTest(t, func(engine *aiproxy.Engine) { engine.Lockdown = true })
	run.nextStart()
	child := run.standIn()
	run.publish(2, run.reportsConnection(), run.gitHubConnection())
	second := run.nextStart()
	if status, _, _ := run.get(second, run.github.URL+"/user", runTestGitHubDecoy); status != http.StatusOK {
		t.Fatalf("the added Connection: status %d", status)
	}
	run.publish(3, run.reportsConnection())
	third := run.nextStart()
	run.stillRunning(child, "removing a Connection")
	run.githubSeen.Store("")

	// What a client is answered when it asks the proxy for a tunnel to the host.
	proxyURL, _ := url.Parse(third.ProxyURL.Reveal())
	password, _ := proxyURL.User.Password()
	host, port := run.hostPort(run.github)
	target := net.JoinHostPort(host, strconv.Itoa(port))
	connection, err := net.DialTimeout("tcp", third.ProxyAddress, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connect, _ := http.NewRequest(http.MethodConnect, "http://"+target, nil)
	connect.Host = target
	connect.SetBasicAuth(proxyURL.User.Username(), password)
	connect.Header.Set("Proxy-Authorization", connect.Header.Get("Authorization"))
	connect.Header.Del("Authorization")
	if err := connect.Write(connection); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), connect)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	t.Logf("a tunnel to the removed Connection's host under lockdown: HTTP %d, X-Phase-Error-Code %q, %s", response.StatusCode, response.Header.Get("X-Phase-Error-Code"), body)
	if response.StatusCode != http.StatusForbidden || response.Header.Get("X-Phase-Error-Code") != "unbound_host_blocked" || strings.Contains(string(body), runTestGitHubLive) {
		t.Fatalf("lockdown answered HTTP %d %q %s", response.StatusCode, response.Header.Get("X-Phase-Error-Code"), body)
	}
	// A provider tool is refused before it can send its request.
	request, _ := http.NewRequest(http.MethodGet, run.github.URL+"/user", nil)
	request.Header.Set("Authorization", "Bearer "+runTestGitHubDecoy)
	if answer, err := run.client(third).Do(request); err == nil {
		answer.Body.Close()
		t.Fatalf("lockdown let a request to the removed Connection's host through: HTTP %d", answer.StatusCode)
	}
	if run.githubSeen.Load() != "" {
		t.Fatalf("under lockdown the service received %q", run.githubSeen.Load())
	}
	if err := run.end(0); err != nil {
		t.Fatalf("the run returned %v", err)
	}
}

// While the proxy is being started again the Console may be out of reach.
// That never stops the command: the start is tried again until it works.
func TestRunKeepsItsCommandWhileTheConsoleCannotBeReached(t *testing.T) {
	run := startRunUnderTest(t)
	first := run.nextStart()
	child := run.standIn()

	run.startAnswer.Store(http.StatusServiceUnavailable)
	run.publish(2, run.reportsConnection(), run.gitHubConnection())
	deadline := time.Now().Add(10 * time.Second)
	for run.refusedStarts.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if run.refusedStarts.Load() < 4 {
		t.Fatalf("the start was tried %d times while the Console was out of reach", run.refusedStarts.Load())
	}
	run.stillRunning(child, "a Console that cannot be reached")
	select {
	case endpoints := <-run.starts:
		t.Fatalf("the proxy started without a config: %s", endpoints.ProxyAddress)
	default:
	}

	run.startAnswer.Store(0)
	second := run.nextStart()
	run.stillRunning(child, "the Console coming back")
	if second.ProxyURL.Reveal() != first.ProxyURL.Reveal() {
		t.Fatal("the proxy came back with another address or password")
	}
	if status, _, _ := run.get(second, run.github.URL+"/user", runTestGitHubDecoy); status != http.StatusOK || run.githubSeen.Load() != "Bearer "+runTestGitHubLive {
		t.Fatalf("the added Connection: status %d, the service received %q", status, run.githubSeen.Load())
	}

	// The command's own exit code is the run's, as it always was.
	err := preserveAIChildExitCode(run.end(3))
	var exit *aiChildExitError
	if !errors.As(err, &exit) || exit.code != 3 {
		t.Fatalf("the run returned %v, want the command's exit code 3", err)
	}
}

// Access that is gone is final. The proxy cannot be started again, so the
// command is stopped, with the message a revoked proxy always gave.
func TestRunStopsItsCommandWhenAccessIsRevokedWhileTheProxyStartsAgain(t *testing.T) {
	run := startRunUnderTest(t)
	run.nextStart()
	child := run.standIn()
	runDirectory := filepath.Dir(child.runFile)

	run.startAnswer.Store(http.StatusUnauthorized)
	run.publish(2, run.reportsConnection(), run.gitHubConnection())
	if err := run.wait(); err != airuntime.ErrAccessRevoked {
		t.Fatalf("the run returned %v, want the revoked access message alone", err)
	}
	if run.refusedStarts.Load() != 1 {
		t.Fatalf("revoked access was asked about %d times", run.refusedStarts.Load())
	}
	deadline := time.Now().Add(5 * time.Second)
	for processIsAlive(child.pid) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if processIsAlive(child.pid) {
		t.Fatal("the command kept running without a proxy that can ever come back")
	}
	if _, err := os.Lstat(runDirectory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the run left its folder behind: %v", err)
	}
}

// The command may end by itself while no proxy is running. Its exit code is
// still the run's, and the run does not wait for the Console to return it.
func TestRunReturnsItsCommandsExitCodeBetweenTwoStartsOfTheProxy(t *testing.T) {
	run := startRunUnderTest(t)
	run.nextStart()
	run.standIn()

	run.startAnswer.Store(http.StatusServiceUnavailable)
	run.publish(2, run.reportsConnection(), run.gitHubConnection())
	deadline := time.Now().Add(10 * time.Second)
	for run.refusedStarts.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if run.refusedStarts.Load() < 2 {
		t.Fatal("the proxy was never between two starts")
	}
	err := preserveAIChildExitCode(run.end(7))
	var exit *aiChildExitError
	if !errors.As(err, &exit) || exit.code != 7 {
		t.Fatalf("the run returned %v, want the command's exit code 7", err)
	}
}

// The proxy's address is the run's from its first start to its end. While the
// proxy is between two starts nothing else can take it (the hook daemon would,
// on another session's next prompt, and the command cannot be told another
// address), and a request made meanwhile waits for the next start instead of
// being refused.
func TestRunKeepsItsAddressWhileTheProxyStartsAgain(t *testing.T) {
	run := startRunUnderTest(t)
	first := run.nextStart()
	child := run.standIn()

	run.startAnswer.Store(http.StatusServiceUnavailable)
	run.publish(2, run.reportsConnection(), run.gitHubConnection())
	deadline := time.Now().Add(10 * time.Second)
	for run.refusedStarts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if run.refusedStarts.Load() == 0 {
		t.Fatal("the proxy was never between two starts")
	}
	if squatter, err := net.Listen("tcp", first.ProxyAddress); err == nil {
		_ = squatter.Close()
		t.Fatal("the proxy's address was free between two starts")
	}
	// What a tool sends now is held, not refused.
	client := run.client(first)
	request, err := http.NewRequest(http.MethodGet, run.github.URL+"/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+runTestGitHubDecoy)
	type answer struct {
		status int
		err    error
	}
	answered := make(chan answer, 1)
	go func() {
		response, err := client.Do(request)
		if err != nil {
			answered <- answer{err: err}
			return
		}
		_ = response.Body.Close()
		answered <- answer{status: response.StatusCode}
	}()
	select {
	case got := <-answered:
		t.Fatalf("a request made between two starts did not wait: status %d, %v", got.status, got.err)
	case <-time.After(300 * time.Millisecond):
	}

	run.startAnswer.Store(0)
	run.nextStart()
	select {
	case got := <-answered:
		if got.err != nil || got.status != http.StatusOK || run.githubSeen.Load() != "Bearer "+runTestGitHubLive {
			t.Fatalf("the held request: status %d, %v, the service received %q", got.status, got.err, run.githubSeen.Load())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the held request was never answered")
	}
	run.stillRunning(child, "the proxy starting again on its own address")
	if err := run.end(0); err != nil {
		t.Fatalf("the run returned %v", err)
	}
}
