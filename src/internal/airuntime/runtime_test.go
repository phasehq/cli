package airuntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/pkg/proxy"
	gokeyring "github.com/zalando/go-keyring"
)

// testConsole is the Console as the runtime may use it when it starts: POST
// runtime/config/ and nothing else. It answers with what config returns,
// under the run the call carried, and keeps every envelope it was sent. A
// call to any other route fails the test: nothing is opened at the Console
// when the proxy starts, and nothing is closed there when it stops.
type testConsole struct {
	*httptest.Server
	mu        sync.Mutex
	envelopes []agentapi.RuntimeEnvelope
}

func newTestConsole(t *testing.T, config func() map[string]any) *testConsole {
	t.Helper()
	console := &testConsole{}
	console.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/v1/agents/runtime/config/") {
			t.Errorf("the runtime called %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var envelope agentapi.RuntimeEnvelope
		if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
			t.Errorf("decode the config call: %v", err)
		}
		console.mu.Lock()
		console.envelopes = append(console.envelopes, envelope)
		console.mu.Unlock()
		payload := config()
		payload["schemaVersion"], payload["run"] = 1, envelope.Run
		_ = json.NewEncoder(w).Encode(payload)
	}))
	t.Cleanup(console.Close)
	return console
}

// sent is every envelope the Console was sent, in order.
func (c *testConsole) sent() []agentapi.RuntimeEnvelope {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]agentapi.RuntimeEnvelope(nil), c.envelopes...)
}

// runtime is a runtime for a person's login against this Console.
func (c *testConsole) runtime(t *testing.T) *Runtime {
	t.Helper()
	client, err := agentapi.NewClient(c.URL, testToken("pss_user:v1:"), c.Client())
	if err != nil {
		t.Fatal(err)
	}
	return &Runtime{
		Client: client, WorkflowID: "workflow-1",
		CAStore: proxy.CAStore{Directory: t.TempDir(), Keyring: &memoryPrivateKeyStore{values: map[string]string{}}},
	}
}

// emptyConfig is a config with nothing granted.
func emptyConfig() map[string]any {
	return map[string]any{"configGeneration": 1, "configEnv": map[string]string{}, "connections": []any{}}
}

// A person's login with no Workflow set has no Agent to run for: the Console
// is not asked and the engine is not started.
func TestAPersonalLoginWithNoWorkflowHasNoAgent(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	runtime := console.runtime(t)
	runtime.WorkflowID = ""
	engine := &recordingEngine{}
	err := runtime.ServeManaged(context.Background(), engine)
	if !errors.Is(err, ErrNoAgent) || err.Error() != "No Agent has been set up for this login. Set one up in the Phase Console." || len(console.sent()) != 0 || len(engine.sessions) != 0 {
		t.Fatalf("a personal login with no Workflow: %v", err)
	}
}

func TestUnavailableEngineFailsBeforeFetchingAConfig(t *testing.T) {
	runtime := &Runtime{Client: nil, WorkflowID: "workflow-123"}
	err := runtime.ServeManaged(context.Background(), UnavailableEngine{})
	if !errors.Is(err, ErrProxyEngineNotReady) {
		t.Fatalf("got %v, want ErrProxyEngineNotReady", err)
	}
	err = runtime.Run(context.Background(), UnavailableEngine{}, []string{"app"})
	if !errors.Is(err, ErrProxyEngineNotReady) {
		t.Fatalf("got %v, want ErrProxyEngineNotReady", err)
	}
}

func TestSavedLoginRejectsV1ServiceTokenAsAuthenticationRequired(t *testing.T) {
	_, err := clientForSavedLogin("https://console.phase.dev", testToken("pss_service:v1:"))
	if !errors.Is(err, ErrAuthenticationRequired) {
		t.Fatalf("v1 Service token error = %v, want ErrAuthenticationRequired", err)
	}
}

func TestSavedLoginRejectsObsoleteAgentTokenAsAuthenticationRequired(t *testing.T) {
	token := "pss_agent:v1:" + strings.Repeat("a", 64)
	_, err := clientForSavedLogin("https://console.phase.dev", token)
	if !errors.Is(err, ErrAuthenticationRequired) {
		t.Fatalf("obsolete Agent token error = %v, want ErrAuthenticationRequired", err)
	}
}

func TestSavedLoginRejectsInvalidHostAsAuthenticationRequired(t *testing.T) {
	_, err := clientForSavedLogin("not-a-url", testToken("pss_agent:v1:"))
	if !errors.Is(err, ErrAuthenticationRequired) {
		t.Fatalf("invalid saved host error = %v, want ErrAuthenticationRequired", err)
	}
}

// A start the Console refuses with HTTP 401, whatever its body says, is a
// login to renew: there is no proxy yet for it to end.
func TestRuntimeClassifiesAuthenticationFailureAtStart(t *testing.T) {
	for name, body := range map[string]string{
		"a bare refusal":       `{"error":"Token expired or deleted"}`,
		"access that is gone":  `{"error":{"code":"agent_access_revoked","message":"Token expired or deleted","retryable":false}}`,
		"an unreadable answer": `Token expired or deleted`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/runtime/config/") {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(body))
					return
				}
				http.NotFound(w, request)
			}))
			defer server.Close()

			client, err := agentapi.NewClient(server.URL, testToken("pss_user:v1:"), server.Client())
			if err != nil {
				t.Fatal(err)
			}
			runtime := &Runtime{Client: client, WorkflowID: "workflow-1"}
			err = runtime.Exec(context.Background(), countingServeEngine{calls: &atomic.Int32{}}, []string{"provider-command"})
			if !errors.Is(err, ErrAuthenticationRequired) {
				t.Fatalf("authentication error = %v, want ErrAuthenticationRequired", err)
			}
			for _, unwanted := range []string{"ai enable", "restart", "Token expired or deleted"} {
				if strings.Contains(err.Error(), unwanted) {
					t.Fatalf("authentication error contains %q: %v", unwanted, err)
				}
			}
		})
	}
}

// What tells a running proxy its access is gone: HTTP 401, or the Console's
// code for it under any status. Nothing else does.
func TestAccessRevokedIsHTTP401OrTheConsolesCode(t *testing.T) {
	for name, test := range map[string]struct {
		err  error
		want bool
	}{
		"401 with the code":        {&agentapi.Error{StatusCode: http.StatusUnauthorized, Code: AccessRevokedCode}, true},
		"401 without a code":       {&agentapi.Error{StatusCode: http.StatusUnauthorized}, true},
		"the code under 403":       {&agentapi.Error{StatusCode: http.StatusForbidden, Code: AccessRevokedCode}, true},
		"wrapped":                  {fmt.Errorf("refresh: %w", &agentapi.Error{StatusCode: http.StatusUnauthorized}), true},
		"a refused device proof":   {&agentapi.Error{StatusCode: http.StatusUnauthorized, DeviceProofRejected: true}, false},
		"a refused proof, wrapped": {fmt.Errorf("refresh: %w", &agentapi.Error{StatusCode: http.StatusUnauthorized, DeviceProofRejected: true}), false},
		"workflow forbidden":       {&agentapi.Error{StatusCode: http.StatusForbidden, Code: "agent_workflow_forbidden"}, false},
		"config changed, retry":    {&agentapi.Error{StatusCode: http.StatusConflict, Code: "agent_config_changed", Retryable: true}, false},
		"the Console is down":      {&agentapi.Error{StatusCode: http.StatusBadGateway}, false},
		"rate limited":             {&agentapi.Error{StatusCode: http.StatusTooManyRequests, Retryable: true}, false},
		"no answer at all":         {errors.New("Agent runtime request failed: connection refused"), false},
		"the context was ended":    {context.Canceled, false},
		"nothing went wrong":       {nil, false},
		"another lifecycle stop":   {ErrSessionReprovisionRequired, false},
	} {
		if got := AccessRevoked(test.err); got != test.want {
			t.Errorf("%s: AccessRevoked = %t, want %t", name, got, test.want)
		}
	}
	for _, unwanted := range []string{"session", "401", "agent_access_revoked"} {
		if strings.Contains(ErrAccessRevoked.Error(), unwanted) {
			t.Errorf("the message a person reads holds %q: %v", unwanted, ErrAccessRevoked)
		}
	}
}

func TestRuntimeRejectsUnsafeConfigBeforeEngineHandoff(t *testing.T) {
	const live = "live-config-credential-value"
	console := newTestConsole(t, func() map[string]any {
		return map[string]any{
			"configGeneration": 1, "configEnv": map[string]string{"UNSAFE": "prefix-" + live},
			"connections": []any{map[string]any{
				"identifiers":    map[string]string{"account": "safe-account"},
				"secretMaterial": map[string]string{"access_token": live}, "agentEnv": map[string]string{},
			}},
		}
	})
	var calls atomic.Int32
	runtime := console.runtime(t)
	runtime.CAStore = proxy.CAStore{}
	err := runtime.ServeManaged(context.Background(), countingServeEngine{calls: &calls})
	if err == nil || calls.Load() != 0 || strings.Contains(err.Error(), live) {
		t.Fatalf("unsafe config handoff: calls=%d err=%v", calls.Load(), err)
	}
}

type countingServeEngine struct{ calls *atomic.Int32 }

func (countingServeEngine) Ready() error { return nil }
func (countingServeEngine) Capabilities() EngineCapabilities {
	return EngineCapabilities{Protocols: []string{"http"}, InjectionActions: []string{"set_header"}}
}
func (engine countingServeEngine) Serve(context.Context, *ProxySession) error {
	engine.calls.Add(1)
	return nil
}
func (countingServeEngine) Run(context.Context, *ProxySession, []string) error { return nil }

// One start of the proxy is one config fetch, under a run label made for that
// start. The engine is handed the envelope the fetch carried, to send with
// every later call, and a second start has a label of its own. Nothing else
// is asked of the Console, at the start or when the proxy stops.
func TestEachStartFetchesOneConfigUnderARunLabelOfItsOwn(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	runtime := console.runtime(t)
	runtime.HarnessLabel = "claude-code"
	engine := &recordingEngine{}
	for range 2 {
		if err := runtime.ServeManaged(context.Background(), engine); err != nil {
			t.Fatal(err)
		}
	}
	sent := console.sent()
	if len(sent) != 2 || len(engine.sessions) != 2 {
		t.Fatalf("config fetches=%d, starts=%d, want 2 each", len(sent), len(engine.sessions))
	}
	for index, envelope := range sent {
		if envelope.SchemaVersion != agentapi.SchemaVersion || envelope.WorkflowID != "workflow-1" || envelope.HarnessLabel != "claude-code" ||
			envelope.Client.Name != "phase-cli" || len(envelope.Client.SupportedSchemaVersions) != 1 ||
			!reflect.DeepEqual(envelope.Client.Protocols, []string{"http"}) || !reflect.DeepEqual(envelope.Client.InjectionActions, []string{"set_header"}) {
			t.Fatalf("envelope %d = %+v", index, envelope)
		}
		if len(envelope.Run) < 8 || len(envelope.Run) > 128 || strings.Trim(envelope.Run, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			t.Fatalf("run label %q is not 8 to 128 URL-safe characters", envelope.Run)
		}
		if envelope.Refresh {
			t.Fatalf("a proxy that is starting said its fetch is a refresh: %+v", envelope)
		}
		handed := engine.sessions[index]
		if !reflect.DeepEqual(handed.envelope, envelope) || handed.configRun != envelope.Run {
			t.Fatalf("start %d: the engine was handed %+v with a config for %q", index, handed.envelope, handed.configRun)
		}
	}
	if sent[0].Run == sent[1].Run {
		t.Fatalf("two starts share the run label %q", sent[0].Run)
	}
}

// A managed serve is one start: when the Console says the proxy's access is
// revoked, it returns that to its supervisor as it is, final, and asks the
// Console for nothing more.
func TestManagedServeReturnsRevokedAccessWithoutStartingAgain(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	engine := &recordingEngine{err: fmt.Errorf("refresh: %w", ErrAccessRevoked)}
	err := console.runtime(t).ServeManaged(context.Background(), engine)
	if !errors.Is(err, ErrAccessRevoked) || errors.Is(err, ErrSessionReprovisionRequired) || errors.Is(err, ErrAuthenticationRequired) {
		t.Fatalf("managed serve error = %v", err)
	}
	if fetches := len(console.sent()); fetches != 1 || len(engine.sessions) != 1 {
		t.Fatalf("config fetches=%d starts=%d, want 1 each", fetches, len(engine.sessions))
	}
	// A foreground run reports it as it is too: nothing about starting again.
	err = console.runtime(t).Run(context.Background(), &runErrorEngine{err: ErrAccessRevoked}, []string{"/usr/local/bin/claude"})
	if err != ErrAccessRevoked {
		t.Fatalf("run error = %v, want the revoked access message alone", err)
	}
}

func TestServeManagedReturnsRawReprovisionSentinelAfterOneStart(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	want := fmt.Errorf("managed proxy requested recycle: %w", ErrSessionReprovisionRequired)
	got := console.runtime(t).ServeManaged(context.Background(), fixedServeErrorEngine{err: want})
	if got != want || !errors.Is(got, ErrSessionReprovisionRequired) {
		t.Fatalf("ServeManaged error = %v, want unchanged wrapped sentinel %v", got, want)
	}
	for _, forbidden := range []string{"restart phase ai serve", "relaunch the harness", "external harness environment"} {
		if strings.Contains(strings.ToLower(got.Error()), forbidden) {
			t.Fatalf("ServeManaged added foreground restart guidance %q: %v", forbidden, got)
		}
	}
	if fetches := len(console.sent()); fetches != 1 {
		t.Fatalf("config fetches=%d, want 1", fetches)
	}
}

func TestRunReportsHarnessFromChildExecutable(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	t.Setenv("CLAUDECODE", "")
	t.Setenv("CODEX", "1")
	if err := console.runtime(t).Run(context.Background(), &recordingEngine{}, []string{"/usr/local/bin/claude"}); err != nil {
		t.Fatal(err)
	}
	if sent := console.sent(); len(sent) != 1 || sent[0].HarnessLabel != "claude-code" {
		t.Fatalf("config call harnessLabel = %+v, want claude-code", sent)
	}
}

func TestExecReportsInvokingHarnessInsteadOfChildExecutable(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	t.Setenv("CLAUDECODE", "")
	t.Setenv("CODEX", "1")
	if err := console.runtime(t).Exec(context.Background(), &recordingEngine{}, []string{"/usr/local/bin/claude"}); err != nil {
		t.Fatal(err)
	}
	if sent := console.sent(); len(sent) != 1 || sent[0].HarnessLabel != "codex" {
		t.Fatalf("config call harnessLabel = %+v, want codex", sent)
	}
}

func TestExecReturnsTransientChildExitCodeUnwrapped(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	err := console.runtime(t).Exec(context.Background(), exitCodeEngine{code: 42}, []string{"provider-command"})
	var exitError interface{ ExitCode() int }
	if !errors.As(err, &exitError) || exitError.ExitCode() != 42 {
		t.Fatalf("transient exec error = %v", err)
	}
}

type exitCodeEngine struct{ code int }

func (exitCodeEngine) Ready() error { return nil }
func (exitCodeEngine) Capabilities() EngineCapabilities {
	return EngineCapabilities{}
}
func (exitCodeEngine) Serve(context.Context, *ProxySession) error { return nil }
func (e exitCodeEngine) Run(context.Context, *ProxySession, []string) error {
	return testExitError{code: e.code}
}

type testExitError struct{ code int }

func (e testExitError) Error() string { return "exit status" }
func (e testExitError) ExitCode() int { return e.code }

// recordingEngine keeps what each start handed it, and serves with err.
type recordingEngine struct {
	mu       sync.Mutex
	sessions []startedWith
	err      error
}

type startedWith struct {
	envelope  agentapi.RuntimeEnvelope
	configRun string
}

func (*recordingEngine) Ready() error { return nil }
func (*recordingEngine) Capabilities() EngineCapabilities {
	return EngineCapabilities{Protocols: []string{"http"}, InjectionActions: []string{"set_header"}}
}
func (e *recordingEngine) Serve(_ context.Context, session *ProxySession) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sessions = append(e.sessions, startedWith{envelope: session.Envelope, configRun: session.Config.Run})
	return e.err
}
func (*recordingEngine) Run(context.Context, *ProxySession, []string) error { return nil }

// runErrorEngine runs its command with err.
type runErrorEngine struct{ err error }

func (*runErrorEngine) Ready() error                                         { return nil }
func (*runErrorEngine) Capabilities() EngineCapabilities                     { return EngineCapabilities{} }
func (*runErrorEngine) Serve(context.Context, *ProxySession) error           { return nil }
func (e *runErrorEngine) Run(context.Context, *ProxySession, []string) error { return e.err }

type fixedServeErrorEngine struct{ err error }

func (fixedServeErrorEngine) Ready() error { return nil }
func (fixedServeErrorEngine) Capabilities() EngineCapabilities {
	return EngineCapabilities{Protocols: []string{"http"}, InjectionActions: []string{"set_header"}}
}
func (engine fixedServeErrorEngine) Serve(context.Context, *ProxySession) error  { return engine.err }
func (fixedServeErrorEngine) Run(context.Context, *ProxySession, []string) error { return nil }

func TestCanonicalConfigFixtureCompilesProviderProcessEnvironment(t *testing.T) {
	payload, err := os.ReadFile("../agentapi/testdata/runtime_config_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var response agentapi.RuntimeConfig
	if err := json.Unmarshal(payload, &response); err != nil {
		t.Fatal(err)
	}
	plan, err := (&ProxySession{Config: &response}).ProviderProcessEnvironment()
	if err != nil {
		t.Fatalf("canonical config environment contract is not executable: %v", err)
	}
	for key, want := range map[string]string{
		"AWS_ACCESS_KEY_ID":     "AKIAPHASEDECOY000000",
		"AWS_SECRET_ACCESS_KEY": "PHX_REDACTED_DECOY",
		"AWS_REGION":            "us-east-1",
		"AWS_DEFAULT_REGION":    "us-east-1",
	} {
		if got := plan.Set[key]; got != want {
			t.Fatalf("provider environment %s=%q, want %q", key, got, want)
		}
	}
	if _, ok := plan.Set["AWS_IAM_USERNAME"]; ok {
		t.Fatal("canonical Integration credential environment retained a generated Dynamic Secret identity")
	}
	for _, key := range []string{"AWS_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"} {
		if !containsEnvironment(plan.Unset, key) {
			t.Fatalf("canonical provider environment did not clean up %s: %v", key, plan.Unset)
		}
	}
}

// A Connection whose environment bindings are newer than this CLI exports
// nothing, and the session's environment still compiles: its credential names
// stay reserved and its clients still trust the proxy, which refuses its calls.
func TestNewerEnvironmentBindingExportsNothingForItsConnection(t *testing.T) {
	payload, err := os.ReadFile("../agentapi/testdata/runtime_config_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatal(err)
	}
	connection := document["connections"].([]any)[0].(map[string]any)
	connection["environmentBindings"].([]any)[0].(map[string]any)["format"] = "file"
	newer, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var response agentapi.RuntimeConfig
	if err := json.Unmarshal(newer, &response); err != nil {
		t.Fatalf("a newer binding failed the session: %v", err)
	}
	if failure := response.Connections[0].AccessPolicyFailure(); failure != agentapi.EnvironmentBindingsUnsupported {
		t.Fatalf("failure = %q", failure)
	}
	session := &ProxySession{Config: &response, CAPaths: proxy.CAPaths{Bundle: "/phase/runtime-ca-bundle.pem"}}
	plan, err := session.CompileProcessEnvironment("http://phase:capability@127.0.0.1:9543", nil, nil)
	if err != nil {
		t.Fatalf("the session environment did not compile: %v", err)
	}
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} {
		if _, set := plan.Set[key]; set {
			t.Errorf("%s was exported for a Connection that is not used", key)
		}
	}
	reserved := proxy.SplitReservedEnvironment(plan.Set[proxy.ReservedEnvironmentKey])
	for _, name := range response.Connections[0].CredentialEnvironment {
		if !containsEnvironment(reserved, name) {
			t.Errorf("%s is no longer reserved", name)
		}
	}
	if plan.Set["AWS_CA_BUNDLE"] != "/phase/runtime-ca-bundle.pem" {
		t.Errorf("AWS_CA_BUNDLE = %q", plan.Set["AWS_CA_BUNDLE"])
	}
	if _, err := session.ProviderProcessEnvironment(); err != nil {
		t.Fatalf("the provider environment did not compile: %v", err)
	}
}

// A Connection whose injection names a whenAbsent newer than this CLI exports
// nothing either, and the session's environment still compiles.
func TestNewerWhenAbsentExportsNothingForItsConnection(t *testing.T) {
	payload, err := os.ReadFile("../agentapi/testdata/runtime_config_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatal(err)
	}
	document["connections"].([]any)[0].(map[string]any)["injection"].(map[string]any)["whenAbsent"] = "retry"
	newer, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var response agentapi.RuntimeConfig
	if err := json.Unmarshal(newer, &response); err != nil {
		t.Fatal(err)
	}
	if failure := response.Connections[0].AccessPolicyFailure(); failure != agentapi.WhenAbsentUnsupported {
		t.Fatalf("failure = %q", failure)
	}
	session := &ProxySession{Config: &response, CAPaths: proxy.CAPaths{Bundle: "/phase/runtime-ca-bundle.pem"}}
	plan, err := session.CompileProcessEnvironment("http://phase:capability@127.0.0.1:9543", nil, nil)
	if err != nil {
		t.Fatalf("the session environment did not compile: %v", err)
	}
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} {
		if _, set := plan.Set[key]; set {
			t.Errorf("%s was exported for a Connection that is not used", key)
		}
	}
	reserved := proxy.SplitReservedEnvironment(plan.Set[proxy.ReservedEnvironmentKey])
	for _, name := range response.Connections[0].CredentialEnvironment {
		if !containsEnvironment(reserved, name) {
			t.Errorf("%s is no longer reserved", name)
		}
	}
}

// The launch environment exports the session's provider credential names for
// phase run, and the AWS SDKs' trust variable for the SigV4 Connection.
func TestCanonicalConfigFixtureExportsReservedNamesAndScopedTrust(t *testing.T) {
	payload, err := os.ReadFile("../agentapi/testdata/runtime_config_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var response agentapi.RuntimeConfig
	if err := json.Unmarshal(payload, &response); err != nil {
		t.Fatal(err)
	}
	session := &ProxySession{Config: &response, CAPaths: proxy.CAPaths{Bundle: "/phase/runtime-ca-bundle.pem"}}
	plan, err := session.CompileProcessEnvironment("http://phase:capability@127.0.0.1:9543", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	value := plan.Set[proxy.ReservedEnvironmentKey]
	reserved := proxy.SplitReservedEnvironment(value)
	for _, name := range append(append([]string{}, response.Connections[0].CredentialEnvironment...), "AWS_CA_BUNDLE", "HTTPS_PROXY", "NO_PROXY") {
		if !containsEnvironment(reserved, name) {
			t.Fatalf("%s lacks %s: %q", proxy.ReservedEnvironmentKey, name, value)
		}
	}
	// It stays far below what an environment variable can carry.
	if len(value) > 2048 {
		t.Fatalf("%s is %d bytes", proxy.ReservedEnvironmentKey, len(value))
	}
	if plan.Set["AWS_CA_BUNDLE"] != "/phase/runtime-ca-bundle.pem" || plan.Set["PGSSLROOTCERT"] != "" {
		t.Fatalf("scoped trust = AWS_CA_BUNDLE %q PGSSLROOTCERT %q", plan.Set["AWS_CA_BUNDLE"], plan.Set["PGSSLROOTCERT"])
	}
	response.Connections[0].CredentialEnvironment = []string{"aws_lower_case"}
	if _, err := session.CompileProcessEnvironment("http://phase:capability@127.0.0.1:9543", nil, nil); err == nil {
		t.Fatal("an invalid credentialEnvironment name was exported")
	}
}

// A NO_PROXY the session inherits may not take a host the proxy reads for
// leak protection off the proxy: the entry is dropped, as one that covers a
// Connection's host is, and every other entry stays.
func TestInheritedNoProxyCannotExemptHostsTheProxyReads(t *testing.T) {
	payload, err := os.ReadFile("../agentapi/testdata/runtime_config_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var response agentapi.RuntimeConfig
	if err := json.Unmarshal(payload, &response); err != nil {
		t.Fatal(err)
	}
	base := []string{"NO_PROXY=api.openai.com,.anthropic.com,internal.example.test,api2.cursor.sh,10.0.0.0/8"}
	entries := func(session *ProxySession) []string {
		t.Helper()
		plan, err := session.CompileProcessEnvironment("http://phase:capability@127.0.0.1:9543", base, nil)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(plan.Set["NO_PROXY"], ",")
	}
	session := &ProxySession{Config: &response, CAPaths: proxy.CAPaths{Bundle: "/phase/ca-bundle.pem"}}
	// A proxy that reads nothing, as with leak protection off, leaves them.
	if got := entries(session); !containsEnvironment(got, "api.openai.com") || !containsEnvironment(got, ".anthropic.com") {
		t.Fatalf("NO_PROXY lost entries nothing asked to drop: %v", got)
	}
	session.ReadHosts = []string{"api.anthropic.com", "api.openai.com", "cursor.sh", "*.cursor.sh"}
	got := entries(session)
	for _, exempt := range []string{"api.openai.com", ".anthropic.com", "api2.cursor.sh"} {
		if containsEnvironment(got, exempt) {
			t.Fatalf("NO_PROXY still exempts %s, a host the proxy reads: %v", exempt, got)
		}
	}
	for _, kept := range []string{"127.0.0.1", "localhost", "internal.example.test", "10.0.0.0/8"} {
		if !containsEnvironment(got, kept) {
			t.Fatalf("NO_PROXY lost %s: %v", kept, got)
		}
	}
}

func TestProxySessionRejectsLiveMaterialInAgentVisibleEnvironment(t *testing.T) {
	const live = "live-upstream-credential-value"
	newSession := func(t *testing.T) *ProxySession {
		t.Helper()
		connection := agentapi.Connection{
			ConnectionID: "connection-test", ServiceType: "github",
			Injection:     agentapi.Injection{Action: "set_header"},
			Identifiers:   map[string]string{"account": "agent-visible-account"},
			DecoyMaterial: map[string]string{"access_token": "agent-visible-decoy"},
			ConfigEnv:     map[string]string{},
		}
		material, _ := json.Marshal(map[string]string{"access_token": live, "account": "agent-visible-account"})
		if err := json.Unmarshal(material, &connection.SecretMaterial); err != nil {
			t.Fatal(err)
		}
		environment, _ := json.Marshal(map[string]string{"GITHUB_TOKEN": "agent-visible-decoy", "ACCOUNT": "agent-visible-account"})
		if err := json.Unmarshal(environment, &connection.AgentEnv); err != nil {
			t.Fatal(err)
		}
		return &ProxySession{Config: &agentapi.RuntimeConfig{
			ConfigEnv: map[string]string{}, Connections: []agentapi.Connection{connection},
		}}
	}
	tests := map[string]func(*ProxySession){
		"session config env": func(session *ProxySession) { session.Config.ConfigEnv["LEAK"] = "prefix-" + live },
		"connection config env": func(session *ProxySession) {
			session.Config.Connections[0].ConfigEnv["LEAK"] = live
		},
		"agent env": func(session *ProxySession) {
			environment, _ := json.Marshal(map[string]string{"LEAK": "prefix-" + live})
			_ = json.Unmarshal(environment, &session.Config.Connections[0].AgentEnv)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			session := newSession(t)
			mutate(session)
			_, err := session.ProviderProcessEnvironment()
			if err == nil || strings.Contains(err.Error(), live) {
				t.Fatalf("unsafe environment error = %v", err)
			}
		})
	}

	safe := newSession(t)
	if err := agentapi.ValidateAgentVisibleEnvironment(safe.Config.ConfigEnv, safe.Config.Connections); err != nil {
		t.Fatalf("explicit Agent-visible identifier was rejected: %v", err)
	}
}

func containsEnvironment(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

type memoryPrivateKeyStore struct {
	mu     sync.Mutex
	values map[string]string
}

func (s *memoryPrivateKeyStore) Get(service, user string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.values[service+"/"+user]
	if !ok {
		return "", gokeyring.ErrNotFound
	}
	return value, nil
}

func (s *memoryPrivateKeyStore) Set(service, user, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[service+"/"+user] = value
	return nil
}

type featureEngine struct{ countingServeEngine }

func (featureEngine) Capabilities() EngineCapabilities {
	return EngineCapabilities{
		Protocols: []string{"http"}, InjectionActions: []string{"set_header", "basic_auth"}, Features: []string{"a_feature"},
	}
}

// The engine's features go with every runtime call, as the engine lists them,
// whatever the login.
func TestStartSendsTheEnginesFeatures(t *testing.T) {
	tests := []struct {
		name     string
		token    string
		engine   Engine
		features string
	}{
		{name: "Agent token", token: testToken("pss_agent:v1:"), engine: featureEngine{}, features: `["a_feature"]`},
		{name: "Personal Access Token", token: testToken("pss_user:v1:"), engine: featureEngine{}, features: `["a_feature"]`},
		{name: "Service Account token", token: testToken("pss_service:v2:"), engine: featureEngine{}, features: `["a_feature"]`},
		{name: "engine without features", token: testToken("pss_agent:v1:"), engine: countingServeEngine{}, features: `[]`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var client struct {
				Features         json.RawMessage `json:"features"`
				InjectionActions []string        `json:"injectionActions"`
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				var body struct {
					Run    string          `json:"run"`
					Client json.RawMessage `json:"client"`
				}
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if err := json.Unmarshal(body.Client, &client); err != nil {
					t.Error(err)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 1, "run": body.Run})
			}))
			defer server.Close()
			apiClient, err := agentapi.NewClient(server.URL, test.token, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			runtime := &Runtime{Client: apiClient, WorkflowID: "workflow-1"}
			if apiClient.TokenType() == agentapi.TokenAgent {
				runtime.WorkflowID = ""
			}
			if _, _, err := runtime.start(context.Background(), test.engine.Capabilities()); err != nil {
				t.Fatal(err)
			}
			if string(client.Features) != test.features {
				t.Fatalf("features = %s, want %s", client.Features, test.features)
			}
			if len(client.InjectionActions) != len(test.engine.Capabilities().InjectionActions) {
				t.Fatalf("injection actions = %v", client.InjectionActions)
			}
		})
	}
}

func customEnvironmentConnection(t *testing.T, id, environmentName, decoy string) agentapi.Connection {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"grantId": "grant-" + id, "connectionId": id, "credentialId": id, "credentialName": id, "credentialProvider": "http",
		"serviceType": "http", "protocol": "http",
		"hosts": []any{map[string]any{"match": "exact", "value": id + ".example.test", "port": 443}},
		"injections": []any{map[string]any{
			"action": "set_header", "name": "Authorization", "valueFormat": "Bearer {value}",
			"valueFrom": map[string]any{"source": "credential", "field": "token"}, "whenAbsent": "attach",
		}},
		"identifiers": map[string]string{}, "decoyMaterial": map[string]string{"token": decoy},
		"configEnv": map[string]string{}, "agentEnv": map[string]string{environmentName: decoy},
		"environmentBindings": []any{map[string]any{
			"name": environmentName, "action": "set", "source": "decoy", "sourceField": "token", "sensitive": true, "systemManaged": false,
		}},
		"secretMaterial": map[string]string{"token": "live-" + id},
	})
	if err != nil {
		t.Fatal(err)
	}
	var connection agentapi.Connection
	if err := json.Unmarshal(payload, &connection); err != nil {
		t.Fatal(err)
	}
	return connection
}

// identifierConnection is a Connection that exports one of its identifiers.
func identifierConnection(t *testing.T, id, serviceType, source, environmentName, value string) agentapi.Connection {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"grantId": "grant-" + id, "connectionId": id, "credentialId": id, "credentialName": id, "credentialProvider": serviceType,
		"serviceType": serviceType, "protocol": "http",
		"hosts": []any{map[string]any{"match": "exact", "value": id + ".example.test", "port": 443}},
		"injections": []any{map[string]any{
			"action": "set_header", "name": "Authorization", "valueFormat": "Bearer {value}",
			"valueFrom": map[string]any{"source": "credential", "field": "token"}, "whenAbsent": "attach",
		}},
		"identifiers": map[string]string{"username": value}, "decoyMaterial": map[string]string{"token": "decoy-" + id + "-0123456789", "username": value},
		"configEnv": map[string]string{}, "agentEnv": map[string]string{environmentName: value},
		"environmentBindings": []any{map[string]any{
			"name": environmentName, "action": "set", "source": source, "sourceField": "username", "sensitive": false, "systemManaged": false,
		}},
		"secretMaterial": map[string]string{"token": "live-" + id + "-abcdefghijklmnop"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var connection agentapi.Connection
	if err := json.Unmarshal(payload, &connection); err != nil {
		t.Fatal(err)
	}
	return connection
}

// Two Connections that export one name the same way with the same value
// agree, and the session starts with that value. A name they would set to
// different values, or export in different ways, still stops the session.
func TestConnectionsThatExportTheSameNameAndValueAgree(t *testing.T) {
	plan := func(connections ...agentapi.Connection) (proxy.ProcessEnvironmentPlan, error) {
		session := &ProxySession{Config: &agentapi.RuntimeConfig{
			ConfigEnv: map[string]string{}, Connections: connections,
		}}
		return session.ProviderProcessEnvironment()
	}
	for name, serviceTypes := range map[string][2]string{
		"custom Connections":   {agentapi.CustomHTTPServiceType, agentapi.CustomHTTPServiceType},
		"packaged Connections": {"github", "gitlab"},
	} {
		same, err := plan(
			identifierConnection(t, "one", serviceTypes[0], "identifier", "SERVICE_USER", "shared-user"),
			identifierConnection(t, "two", serviceTypes[1], "identifier", "SERVICE_USER", "shared-user"),
		)
		if err != nil || same.Set["SERVICE_USER"] != "shared-user" {
			t.Fatalf("%s that agree on SERVICE_USER: %q, %v", name, same.Set["SERVICE_USER"], err)
		}
	}
	if _, err := plan(
		identifierConnection(t, "one", "github", "identifier", "SERVICE_USER", "first-user"),
		identifierConnection(t, "two", "gitlab", "identifier", "SERVICE_USER", "second-user"),
	); err == nil {
		t.Fatal("two Connections set SERVICE_USER to different values and the session started")
	}
	if _, err := plan(
		identifierConnection(t, "one", "github", "identifier", "SERVICE_USER", "shared-user"),
		identifierConnection(t, "two", "gitlab", "decoy", "SERVICE_USER", "shared-user"),
	); err == nil {
		t.Fatal("two Connections export SERVICE_USER in different ways and the session started")
	}
}

// Custom HTTP Connections share one service type but are different services,
// so each exports its own decoy. Only a name two of them disagree on is left
// for explicit per-Connection selection.
func TestCustomConnectionsEachExportTheirEnvironment(t *testing.T) {
	plan := func(connections ...agentapi.Connection) map[string]string {
		t.Helper()
		session := &ProxySession{Config: &agentapi.RuntimeConfig{
			ConfigEnv: map[string]string{}, Connections: connections,
		}}
		environment, err := session.ProviderProcessEnvironment()
		if err != nil {
			t.Fatal(err)
		}
		return environment.Set
	}
	billing := customEnvironmentConnection(t, "billing", "BILLING_API_KEY", "decoy-billing-0123456789")
	search := customEnvironmentConnection(t, "search", "SEARCH_API_KEY", "decoy-search-0123456789")
	if set := plan(billing, search); set["BILLING_API_KEY"] != "decoy-billing-0123456789" || set["SEARCH_API_KEY"] != "decoy-search-0123456789" {
		t.Fatalf("two custom Connections did not both export their decoys: %v", set)
	}

	clashing := customEnvironmentConnection(t, "clashing", "BILLING_API_KEY", "decoy-clashing-0123456789")
	set := plan(billing, search, clashing)
	if _, exported := set["BILLING_API_KEY"]; exported || set["SEARCH_API_KEY"] != "decoy-search-0123456789" {
		t.Fatalf("a contested name was exported, or an uncontested one was dropped: %v", set)
	}

	// Packaged services are unchanged: two Connections of one service never
	// pick a default identity.
	first := customEnvironmentConnection(t, "first", "EXAMPLE_TOKEN", "decoy-first-0123456789")
	second := customEnvironmentConnection(t, "second", "OTHER_TOKEN", "decoy-second-0123456789")
	first.ServiceType, second.ServiceType = "github", "github"
	if set := plan(first, second, search); len(set) != 1 || set["SEARCH_API_KEY"] == "" {
		t.Fatalf("packaged Connections of one service exported a default identity: %v", set)
	}
}

type capturingServeEngine struct {
	countingServeEngine
	served func(*ProxySession)
}

func (engine capturingServeEngine) Serve(_ context.Context, session *ProxySession) error {
	engine.calls.Add(1)
	engine.served(session)
	return nil
}

// A custom Connection's value that collides with something the Agent can see
// costs that Connection its material, not the Workflow its proxy. A
// packaged value in the same position still stops the start before the
// engine is reached.
func TestRuntimeServesWhenOnlyACustomValueIsExposed(t *testing.T) {
	const collidingValue = "member-entered-value-01"
	configWith := func(connections ...any) map[string]any {
		return map[string]any{"configGeneration": 1, "configEnv": map[string]string{}, "connections": connections}
	}
	custom := map[string]any{
		"grantId": "grant-custom", "connectionId": "connection-custom", "credentialId": "connection-custom",
		"credentialName": "Example API", "credentialProvider": "http", "serviceType": "http", "protocol": "http",
		"hosts": []any{map[string]any{"match": "exact", "value": "api.example.test", "port": 443}},
		"injections": []any{map[string]any{
			"action": "set_header", "name": "Authorization", "valueFormat": "Bearer {value}",
			"valueFrom": map[string]any{"source": "credential", "field": "token"}, "whenAbsent": "attach",
		}},
		"identifiers": map[string]string{"account": "acct-" + collidingValue}, "decoyMaterial": map[string]string{"token": "sk-decoy-0123456789abcdef"},
		"configEnv": map[string]string{}, "agentEnv": map[string]string{}, "environmentBindings": []any{},
		"secretMaterial": map[string]string{"token": collidingValue},
	}
	packaged := map[string]any{
		"grantId": "grant-pg", "connectionId": "connection-pg", "credentialId": "credential-pg",
		"credentialName": "Postgres", "credentialProvider": "postgres", "serviceType": "postgres", "protocol": "postgres",
		"hosts":     []any{map[string]any{"match": "exact", "value": "db.example", "port": 5432}},
		"injection": map[string]any{"action": "pg_handshake"}, "identifiers": map[string]string{"username": "db-user"},
		"decoyMaterial": map[string]string{"password": "pg-decoy-0123456789"}, "agentEnv": map[string]string{},
		"configEnv": map[string]string{}, "environmentBindings": []any{},
		"secretMaterial": map[string]string{"username": "db-user", "password": "pg-live-0123456789"},
	}
	serve := func(t *testing.T, payload map[string]any, served func(*ProxySession)) (error, int32) {
		t.Helper()
		console := newTestConsole(t, func() map[string]any { return payload })
		var calls atomic.Int32
		err := console.runtime(t).ServeManaged(context.Background(), capturingServeEngine{countingServeEngine: countingServeEngine{calls: &calls}, served: served})
		return err, calls.Load()
	}

	err, calls := serve(t, configWith(custom, packaged), func(session *ProxySession) {
		exposed, intact := session.Config.Connections[0], session.Config.Connections[1]
		if exposed.MaterialFailure() != agentapi.MaterialFailureExposed || len(exposed.SecretMaterial.Clone()) != 0 {
			t.Errorf("the exposed custom value reached the engine: %q", exposed.MaterialFailure())
		}
		if live, _ := intact.SecretMaterial.Get("password"); live != "pg-live-0123456789" {
			t.Error("the packaged Connection lost its material")
		}
		if _, err := session.ProviderProcessEnvironment(); err != nil {
			t.Errorf("the session environment no longer compiles: %v", err)
		}
	})
	if err != nil || calls != 1 {
		t.Fatalf("a custom value collision ended the start: calls=%d err=%v", calls, err)
	}

	leaking := map[string]any{}
	for key, value := range packaged {
		leaking[key] = value
	}
	leaking["identifiers"] = map[string]string{"username": "db-user", "note": "contains pg-live-0123456789"}
	err, calls = serve(t, configWith(leaking), func(*ProxySession) {})
	if !errors.Is(err, agentapi.ErrUnsafeAgentVisibleEnvironment) || calls != 0 || strings.Contains(err.Error(), "pg-live-0123456789") {
		t.Fatalf("a packaged value collision reached the engine: calls=%d err=%v", calls, err)
	}
}

// labelEngine keeps the harness label each start hands it.
type labelEngine struct {
	mu     sync.Mutex
	labels []string
}

func (*labelEngine) Ready() error { return nil }
func (*labelEngine) Capabilities() EngineCapabilities {
	return EngineCapabilities{Protocols: []string{"http"}, InjectionActions: []string{"set_header"}}
}
func (e *labelEngine) keep(session *ProxySession) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.labels = append(e.labels, session.HarnessLabel)
	return nil
}
func (e *labelEngine) Serve(_ context.Context, session *ProxySession) error { return e.keep(session) }
func (e *labelEngine) Run(_ context.Context, session *ProxySession, _ []string) error {
	return e.keep(session)
}

// A proxy started for one command is told which harness that command is, so
// it can name its clients' flows as that tool's. A proxy that serves whatever
// reaches it is told nothing, whatever harness happened to start it.
func TestTheEngineIsToldTheHarnessOnlyWhenItServesOne(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	t.Setenv("CLAUDECODE", "")
	t.Setenv("CURSOR_AGENT", "")
	t.Setenv("OPENCODE", "")
	t.Setenv("AGENT", "")
	t.Setenv("CODEX", "1")
	newRuntime := func() *Runtime { return console.runtime(t) }
	engine := &labelEngine{}
	// phase ai run -- claude: the child is the harness.
	if err := newRuntime().Run(context.Background(), engine, []string{"/usr/local/bin/claude"}); err != nil {
		t.Fatal(err)
	}
	// phase ai run --harness: what the caller resolved.
	labelled := newRuntime()
	labelled.HarnessLabel = "opencode"
	if err := labelled.Run(context.Background(), engine, []string{"/opt/launcher"}); err != nil {
		t.Fatal(err)
	}
	// phase ai exec: the harness that invoked it.
	if err := newRuntime().Exec(context.Background(), engine, []string{"/usr/bin/true"}); err != nil {
		t.Fatal(err)
	}
	// The hook-managed proxy serves every harness on the machine.
	if err := newRuntime().ServeManaged(context.Background(), engine); err != nil {
		t.Fatal(err)
	}
	if want := []string{"claude-code", "opencode", "codex", ""}; !reflect.DeepEqual(engine.labels, want) {
		t.Fatalf("the engine was told %q, want %q", engine.labels, want)
	}
}

// renewingEngine runs its command by renewing the session it was handed as
// often as it is told, as an engine does whose proxy is started again under a
// running command. It keeps every session, and what the last renewal said.
type renewingEngine struct {
	countingServeEngine
	renewals int
	sessions []*ProxySession
	renewErr error
}

func (e *renewingEngine) Run(ctx context.Context, session *ProxySession, _ []string) error {
	e.sessions = append(e.sessions, session)
	for range e.renewals {
		next, err := session.Renew(ctx)
		if err != nil {
			e.renewErr = err
			return err
		}
		e.sessions = append(e.sessions, next)
		session = next
	}
	return nil
}

// A proxy started for a command can be started again under it. Each renewal
// is one config fetch under a run label of its own, as a start is, and the
// session it returns keeps what the running command was given and cannot be
// handed again: the CA, where its bundle is, and whose traffic it is. A proxy
// that runs no command is one start, and is handed no way to renew.
func TestACommandsSessionRenewsWithTheSameCAUnderARunLabelOfItsOwn(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	runtime := console.runtime(t)
	runtime.HarnessLabel = "claude-code"
	engine := &renewingEngine{countingServeEngine: countingServeEngine{calls: &atomic.Int32{}}, renewals: 2}
	if err := runtime.Run(context.Background(), engine, []string{"/usr/local/bin/claude"}); err != nil {
		t.Fatal(err)
	}
	sent := console.sent()
	if len(sent) != 3 || len(engine.sessions) != 3 {
		t.Fatalf("config fetches=%d sessions=%d, want 3 each", len(sent), len(engine.sessions))
	}
	first := engine.sessions[0]
	runs := map[string]bool{}
	for index, session := range engine.sessions {
		if session.Renew == nil {
			t.Fatalf("session %d cannot be renewed", index)
		}
		if session.CA != first.CA || session.CAPaths != first.CAPaths || session.Client != first.Client {
			t.Fatalf("session %d was handed another CA, bundle or login", index)
		}
		if session.HarnessLabel != "claude-code" || session.Inventory == nil || session.Inventory.Directory != first.Inventory.Directory {
			t.Fatalf("session %d = harness %q, inventory %+v", index, session.HarnessLabel, session.Inventory)
		}
		if session.Envelope.Run == "" || session.Config.Run != session.Envelope.Run || runs[session.Envelope.Run] || sent[index].Run != session.Envelope.Run {
			t.Fatalf("session %d has run label %q, the Console was sent %q", index, session.Envelope.Run, sent[index].Run)
		}
		if sent[index].Refresh {
			t.Fatalf("fetch %d said it was a refresh of a running proxy", index)
		}
		runs[session.Envelope.Run] = true
	}

	var served *ProxySession
	if err := console.runtime(t).ServeManaged(context.Background(), sessionCapture{&served}); err != nil {
		t.Fatal(err)
	}
	if served == nil || served.Renew != nil {
		t.Fatalf("a proxy that runs no command was handed a way to renew: %+v", served)
	}
}

type sessionCapture struct{ session **ProxySession }

func (sessionCapture) Ready() error                     { return nil }
func (sessionCapture) Capabilities() EngineCapabilities { return EngineCapabilities{} }
func (c sessionCapture) Serve(_ context.Context, session *ProxySession) error {
	*c.session = session
	return nil
}
func (sessionCapture) Run(context.Context, *ProxySession, []string) error { return nil }

// What the Console answers a renewal with decides whether the command lives.
// Access that is gone is final, and says so as a refresh of the running proxy
// would have: the proxy was running. Anything else is returned as it is, for
// the engine to try again.
func TestARenewalTellsRevokedAccessFromAConsoleThatCannotBeReached(t *testing.T) {
	for name, test := range map[string]struct {
		status  int
		body    string
		revoked bool
	}{
		"401":                 {http.StatusUnauthorized, `{"error":"Token expired or deleted"}`, true},
		"the code under 403":  {http.StatusForbidden, `{"error":{"code":"agent_access_revoked","message":"The Agent is disabled.","retryable":false,"details":{}}}`, true},
		"the Console is down": {http.StatusServiceUnavailable, `{"error":{"code":"unavailable","message":"unavailable","retryable":true,"details":{}}}`, false},
		"rate limited":        {http.StatusTooManyRequests, `{"error":{"code":"throttled","message":"slow down","retryable":true,"details":{}}}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var fetches atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var envelope agentapi.RuntimeEnvelope
				_ = json.NewDecoder(r.Body).Decode(&envelope)
				if fetches.Add(1) == 1 {
					_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 1, "run": envelope.Run, "configGeneration": 1, "configEnv": map[string]string{}, "connections": []any{}})
					return
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			client, err := agentapi.NewClient(server.URL, testToken("pss_user:v1:"), server.Client())
			if err != nil {
				t.Fatal(err)
			}
			runtime := &Runtime{Client: client, WorkflowID: "workflow-1",
				CAStore: proxy.CAStore{Directory: t.TempDir(), Keyring: &memoryPrivateKeyStore{values: map[string]string{}}}}
			engine := &renewingEngine{countingServeEngine: countingServeEngine{calls: &atomic.Int32{}}, renewals: 1}
			err = runtime.Run(context.Background(), engine, []string{"/usr/local/bin/claude"})
			if err == nil || err != engine.renewErr || len(engine.sessions) != 1 {
				t.Fatalf("run error = %v, renewal error = %v, sessions = %d", err, engine.renewErr, len(engine.sessions))
			}
			if test.revoked && err != ErrAccessRevoked {
				t.Fatalf("renewal error = %v, want the revoked access message alone", err)
			}
			if !test.revoked && (errors.Is(err, ErrAccessRevoked) || errors.Is(err, ErrAuthenticationRequired) || AccessRevoked(err)) {
				t.Fatalf("a failure that may pass was reported as final: %v", err)
			}
		})
	}
}

// A run and a one-off command return what their engine returned, as it is.
// Nothing tells the human to start anything again: an engine that keeps its
// command running through a changed config never returns that at all.
func TestRunAndExecAddNothingToWhatTheEngineReturned(t *testing.T) {
	console := newTestConsole(t, emptyConfig)
	want := fmt.Errorf("the config changed: %w", ErrSessionReprovisionRequired)
	for name, run := range map[string]func(*Runtime, Engine, []string) error{
		"run":  func(r *Runtime, e Engine, c []string) error { return r.Run(context.Background(), e, c) },
		"exec": func(r *Runtime, e Engine, c []string) error { return r.Exec(context.Background(), e, c) },
	} {
		got := run(console.runtime(t), &runErrorEngine{err: want}, []string{"/usr/local/bin/claude"})
		if got != want {
			t.Fatalf("%s error = %v, want %v unchanged", name, got, want)
		}
		for _, forbidden := range []string{"terminated", "again"} {
			if strings.Contains(got.Error(), forbidden) {
				t.Fatalf("%s error tells the human to start again (%q): %v", name, forbidden, got)
			}
		}
	}
}
