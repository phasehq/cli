package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/leakguard"
	"github.com/phasehq/cli/internal/remoteapi"
	"github.com/phasehq/cli/internal/tunnel/engine"
	"github.com/phasehq/cli/internal/tunnel/helper"
	"github.com/phasehq/cli/pkg/censor"
	"github.com/phasehq/cli/pkg/config"
	"github.com/phasehq/cli/pkg/phase"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
	sdk "github.com/phasehq/golang-sdk/v2/phase"
	gokeyring "github.com/zalando/go-keyring"
)

// downSession makes the process look like it runs inside a Phase AI session
// whose proxy is not listening.
func downSession(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": "http://phase:capability@" + address}
	previous := leakguard.Environment
	leakguard.Environment = func(key string) string { return environment[key] }
	t.Cleanup(func() { leakguard.Environment = previous })
}

func captureLeakWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buffer bytes.Buffer
	previous := leakWarnings
	leakWarnings = &buffer
	t.Cleanup(func() { leakWarnings = previous })
	return &buffer
}

var leakTestSecrets = []sdk.SecretResult{
	{Key: "STRIPE_KEY", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS", Type: "secret", Path: "/"},
	{Key: "LOG_LEVEL", Value: "debug", Type: "config", Path: "/"},
}

func TestAgentLoginRefusesWhenLeakProtectionIsDown(t *testing.T) {
	downSession(t)
	warnings := captureLeakWarnings(t)
	err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets)
	if !errors.Is(err, errLeakProtectionUnreachable) {
		t.Fatalf("an Agent login carried on without leak protection: %v", err)
	}
	if !strings.Contains(err.Error(), "phase ai status") || strings.Contains(err.Error(), "sk_live") || strings.Count(err.Error(), "\n") != 0 {
		t.Fatalf("the refusal is not one clear line: %q", err.Error())
	}
	if warnings.Len() != 0 {
		t.Fatal("an Agent refusal also printed a warning")
	}
}

// A session that kept its marker and lost its proxy variables is treated as
// a session whose leak protection is down: an Agent login is refused and any
// other login is warned, where a shell outside a session is told nothing.
func TestASessionWithoutItsProxyVariablesIsNotTakenForNoSession(t *testing.T) {
	previousEnvironment := leakguard.Environment
	leakguard.Environment = func(key string) string {
		if key == "PHASE_AI_ENABLED" {
			return "1"
		}
		return ""
	}
	t.Cleanup(func() { leakguard.Environment = previousEnvironment })
	previousStat := leakRuntimeStat
	leakRuntimeStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	t.Cleanup(func() { leakRuntimeStat = previousStat })
	warnings := captureLeakWarnings(t)
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); !errors.Is(err, errLeakProtectionUnreachable) {
		t.Fatalf("an Agent login was handed values in a session with no leak protection: %v", err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("an Agent refusal also printed a warning: %q", warnings.String())
	}
	if err := protectValues(context.Background(), false, []leakguard.Value{{Type: "secret", ID: "STRIPE_KEY", Value: leakTestSecrets[0].Value}}); err != nil {
		t.Fatalf("a personal login was refused: %v", err)
	}
	if got := warnings.String(); got != leakProtectionWarning+"\n" {
		t.Fatalf("warning: %q", got)
	}
}

func TestOtherLoginsWarnOnceAndCarryOn(t *testing.T) {
	downSession(t)
	warnings := captureLeakWarnings(t)
	if err := protectValues(context.Background(), false, []leakguard.Value{{Type: "secret", ID: "STRIPE_KEY", Value: leakTestSecrets[0].Value}}); err != nil {
		t.Fatalf("a personal login was refused: %v", err)
	}
	if got := warnings.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "phase ai status") || strings.Contains(got, "sk_live") {
		t.Fatalf("warning: %q", got)
	}
}

// A value too short to protect is still handed out, to an Agent login too,
// and the command says how many such values there were, and how many were
// protected in part, and nothing else of them.
func TestValuesThatCouldNotBeProtectedAreCountedInAWarning(t *testing.T) {
	const short = "Pa55w0rd!x"
	previous := leakRegister
	t.Cleanup(func() { leakRegister = previous })
	interceptionWorks(t)
	session := leakguard.Proxy{URL: "http://phase:capability@127.0.0.1:1", Source: leakguard.SourceSession}
	for _, c := range []struct {
		unprotected, partial int
		want                 string
	}{
		{0, 0, ""},
		{1, 0, "Phase: 1 value from this command is too short or plain to protect, so it is not removed from model traffic.\n"},
		{3, 0, "Phase: 3 values from this command are too short or plain to protect, so they are not removed from model traffic.\n"},
		{0, 1, "Phase: 1 value from this command is protected in part: a part of it that may be secret could not be protected, so it is not removed from model traffic.\n"},
		{1, 2, "Phase: 1 value from this command is too short or plain to protect, so it is not removed from model traffic. " +
			"2 values from this command are protected in part: parts of them that may be secret could not be protected, so they are not removed from model traffic.\n"},
	} {
		for _, agent := range []bool{true, false} {
			warnings := captureLeakWarnings(t)
			leakRegister = func(_ context.Context, _ leakguard.Proxy, values []leakguard.Value) (leakguard.Result, error) {
				return leakguard.Result{Added: len(values) - c.unprotected, Unprotected: c.unprotected, Partial: c.partial}, nil
			}
			values := []leakguard.Value{
				{Type: "secret", ID: "DB_PASSWORD", Value: short}, {Type: "secret", ID: "ADMIN_PIN", Value: "4821"},
				{Type: "secret", ID: "DEPLOY_KEY", Value: "k9"}, {Type: "secret", ID: "STRIPE_KEY", Value: leakTestSecrets[0].Value},
			}
			if err := protectValuesWith(context.Background(), []leakguard.Proxy{session}, agent, values); err != nil {
				t.Fatalf("agent=%t: %d unprotected values refused the command: %v", agent, c.unprotected, err)
			}
			got := warnings.String()
			if got != c.want {
				t.Fatalf("agent=%t: %d unprotected values warned %q, want %q", agent, c.unprotected, got, c.want)
			}
			// Every proxy is sent the same values, so two that took them say it once.
			again := captureLeakWarnings(t)
			machine := leakguard.Proxy{URL: "http://phase:capability@127.0.0.1:2", Source: leakRuntimeSource}
			if err := protectValuesWith(context.Background(), []leakguard.Proxy{session, machine}, agent, values); err != nil || again.String() != c.want {
				t.Fatalf("agent=%t: with two proxies, %d unprotected values warned %q, want %q (%v)", agent, c.unprotected, again.String(), c.want, err)
			}
			for _, value := range values {
				if strings.Contains(got, value.Value) || strings.Contains(got, value.ID) {
					t.Fatalf("the warning names a value or its key: %q", got)
				}
			}
		}
	}
}

func TestNothingIsRegisteredOutsideASessionOrForConfig(t *testing.T) {
	calls := 0
	previous := leakRegister
	leakRegister = func(context.Context, leakguard.Proxy, []leakguard.Value) (leakguard.Result, error) {
		calls++
		return leakguard.Result{}, errors.New("unreachable")
	}
	t.Cleanup(func() { leakRegister = previous })
	previousEnvironment := leakguard.Environment
	leakguard.Environment = func(string) string { return "" }
	t.Cleanup(func() { leakguard.Environment = previousEnvironment })
	// Outside a session with no proxy nothing is registered, and an Agent
	// login is refused: nothing reads its model traffic.
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); !errors.Is(err, errLeakModelTrafficUnread) || calls != 0 {
		t.Fatalf("outside a session: %v, %d calls", err, calls)
	}
	downSession(t)
	interceptionWorks(t)
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets[1:]); err != nil || calls != 0 {
		t.Fatalf("config values were registered: %v, %d calls", err, calls)
	}
	var registered []leakguard.Value
	leakRegister = func(_ context.Context, _ leakguard.Proxy, values []leakguard.Value) (leakguard.Result, error) {
		registered = values
		return leakguard.Result{Added: len(values)}, nil
	}
	dynamic := sdk.SecretResult{Key: "DB_PASSWORD", Value: "Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3", IsDynamic: true}
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, append(leakTestSecrets, dynamic)); err != nil {
		t.Fatal(err)
	}
	if len(registered) != 2 || registered[0].Type != "secret" || registered[0].ID != "STRIPE_KEY" || registered[1].Type != "dynamic" {
		t.Fatalf("registered: %+v", registered)
	}
	// This backend knows no Phase id for them, so each is registered under its
	// key name and says so.
	if !registered[0].KeyName || !registered[1].KeyName {
		t.Fatalf("a key name was registered as an id of the Console's: %+v", registered)
	}
}

func TestLeaseCredentialsAreFoundInADynamicSecretsResponse(t *testing.T) {
	payload := []byte(`[{"id":"ds-1","name":"db","lease":{"id":"lease-123","credentials":[{"key":"DB_USER","value":"phase_user_8f2k"},{"key":"DB_PASSWORD","value":"Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3"}]}},{"id":"ds-2","lease":null}]`)
	var values []leakguard.Value
	var root any
	_ = json.Unmarshal(payload, &root)
	collectLeaseCredentials(root, &values, 0)
	if len(values) != 2 || values[0].Type != "dynamic" || values[0].ID != "lease-123" || values[1].Value != "Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3" {
		t.Fatalf("lease credentials: %+v", values)
	}
	// A lease's id is the Console's own, not a key name.
	if values[0].KeyName || values[1].KeyName {
		t.Fatalf("a lease id was registered as a key name: %+v", values)
	}
}

func TestStatusLineSummarisesLeakProtection(t *testing.T) {
	line := leakProtectionSummary(remoteapi.LeakProtectionStatus{
		Mode: "censor", SecretsKnown: 12, Unprotected: 1,
		InspectedHosts: []string{"api.anthropic.com"}, UnreadHosts: []string{"*.cursor.sh", "cursor.sh"},
	})
	want := "censor (secrets in model traffic are replaced with placeholders); 12 secrets known, 1 too short or plain to protect; not inspected: *.cursor.sh, cursor.sh"
	if line != want {
		t.Fatalf("status line:\n%s\n%s", line, want)
	}
	if line := leakProtectionSummary(remoteapi.LeakProtectionStatus{Mode: "off", SecretsKnown: 1}); line != "off (model traffic is not inspected); 1 secret known" {
		t.Fatalf("off: %s", line)
	}
	// Values protected in part are counted next to those not protected.
	line = leakProtectionSummary(remoteapi.LeakProtectionStatus{Mode: "censor", SecretsKnown: 4, Unprotected: 1, Partial: 2})
	if want := "censor (secrets in model traffic are replaced with placeholders); 4 secrets known, 1 too short or plain to protect, 2 protected in part"; line != want {
		t.Fatalf("status line:\n%s\n%s", line, want)
	}
	// A host that would be read, and is not being read now, is listed with
	// why; a host the table never reads has no reason to give.
	line = leakProtectionSummary(remoteapi.LeakProtectionStatus{
		Mode: "censor", SecretsKnown: 2, InspectedHosts: []string{"api.openai.com"},
		UnreadHosts:   []string{"*.cursor.sh", "api.anthropic.com", "cursor.sh", "opencode.ai"},
		UnreadReasons: map[string][]string{"opencode.ai": {"hello_resumption", "upstream_handshake_failed"}, "api.anthropic.com": {"tls_refused"}},
	})
	want = "censor (secrets in model traffic are replaced with placeholders); 2 secrets known; not inspected: *.cursor.sh, api.anthropic.com (tls_refused), cursor.sh, opencode.ai (hello_resumption, upstream_handshake_failed)"
	if line != want {
		t.Fatalf("status line:\n%s\n%s", line, want)
	}
}

// The status line counts the pattern rules that are not applied and names
// none: the ids are in the status JSON for whoever needs them. phase ai status
// prints the line as the proxy's status says it.
func TestStatusLineCountsSkippedRulesAndNamesNone(t *testing.T) {
	status := remoteapi.LeakProtectionStatus{
		Mode: "censor", SecretsKnown: 3, Unprotected: 1, RulesSkipped: 2, SkippedRules: []string{"later-format", "phase-user-token"},
		InspectedHosts: []string{"api.anthropic.com"}, UnreadHosts: []string{"cursor.sh"},
	}
	want := "censor (secrets in model traffic are replaced with placeholders); 3 secrets known, 1 too short or plain to protect; 2 pattern rules skipped; not inspected: cursor.sh"
	if line := leakProtectionSummary(status); line != want || strings.Contains(line, "later-format") || strings.Contains(line, "phase-user-token") {
		t.Fatalf("status line:\n%s\n%s", line, want)
	}
	status.RulesSkipped, status.Unprotected, status.UnreadHosts = 1, 0, nil
	if line := leakProtectionSummary(status); line != "censor (secrets in model traffic are replaced with placeholders); 3 secrets known; 1 pattern rule skipped" {
		t.Fatalf("one rule: %s", line)
	}

	// The whole command, against a proxy whose status says so. It reads the
	// setup and the login, so both point at files of the test's own.
	directory := withHookRuntimeDirectory(t)
	withAICAKeystore(t, gokeyring.ErrNotFound)
	originalAIConfig, originalConfig := config.AIConfigPath, config.ConfigFilePath
	config.AIConfigPath = filepath.Join(t.TempDir(), "ai.json")
	config.ConfigFilePath = filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(func() { config.AIConfigPath, config.ConfigFilePath = originalAIConfig, originalConfig })
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != "http://phase.invalid/v1/status" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"schemaVersion":1,"kind":"phase.ai.status","safeToPrint":true,"connections":[],` +
			`"leakProtection":{"mode":"censor","secretsKnown":3,"unprotected":0,"inspectedHosts":["api.anthropic.com"],"unreadHosts":[],` +
			`"rulesSkipped":2,"skippedRules":["later-format","phase-user-token"]}}`))
	}))
	t.Cleanup(proxy.Close)
	hookProxyState(t, directory, strings.Replace(proxy.URL, "http://", "http://phase:"+leakTestCapability+"@", 1), os.Getpid())
	rendered := renderAIStatus(context.Background())
	if !strings.Contains(rendered, "Leaks:       censor (secrets in model traffic are replaced with placeholders); 3 secrets known; 2 pattern rules skipped\n") ||
		strings.Contains(rendered, "later-format") {
		t.Fatalf("phase ai status:\n%s", rendered)
	}
}

// A full inventory says so, for an Agent and for anyone else, and never
// claims the proxy could not be reached.
func TestAFullInventoryHasItsOwnMessage(t *testing.T) {
	downSession(t)
	previous := leakRegister
	leakRegister = func(context.Context, leakguard.Proxy, []leakguard.Value) (leakguard.Result, error) {
		return leakguard.Result{}, leakguard.ErrInventoryFull
	}
	t.Cleanup(func() { leakRegister = previous })
	values := []leakguard.Value{{Type: "secret", ID: "STRIPE_KEY", Value: leakTestSecrets[0].Value}}
	warnings := captureLeakWarnings(t)
	err := protectValues(context.Background(), true, values)
	if !errors.Is(err, errLeakInventoryFull) || !strings.Contains(err.Error(), "no room") || strings.Contains(err.Error(), "reach") ||
		!strings.Contains(err.Error(), "Restarting the Phase AI proxy makes room") {
		t.Fatalf("Agent: %v", err)
	}
	if err := protectValues(context.Background(), false, values); err != nil {
		t.Fatal(err)
	}
	got := warnings.String()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "no room") || strings.Contains(got, "reach") {
		t.Fatalf("warning: %q", got)
	}
	// A stored inventory is not cleared by a restart, and nothing says it is.
	for _, said := range []string{err.Error(), got} {
		if strings.Contains(said, "clear") || !strings.Contains(said, "registered most recently") {
			t.Fatalf("the message says what a restart does not do: %q", said)
		}
	}
}

// An Agent login handing out values with nothing reading its model traffic
// is refused, every time, with one line that names what the human runs and
// carries no value. Nothing is printed on the warning stream.
func TestAgentLoginIsRefusedWhenNothingReadsItsModelTraffic(t *testing.T) {
	previousEnvironment := leakguard.Environment
	leakguard.Environment = func(string) string { return "" }
	t.Cleanup(func() { leakguard.Environment = previousEnvironment })
	warnings := captureLeakWarnings(t)
	for i := 0; i < 3; i++ {
		err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets)
		if !errors.Is(err, errLeakModelTrafficUnread) {
			t.Fatalf("an Agent login with nothing reading its model traffic was handed values: %v", err)
		}
		if strings.Contains(err.Error(), "sk_live") || !strings.Contains(err.Error(), "phase ai run") || strings.Count(err.Error(), "\n") != 0 {
			t.Fatalf("the refusal is not one clear line: %q", err.Error())
		}
		if helper.Supported() != strings.Contains(err.Error(), "phase up") {
			t.Fatalf("the refusal names phase up only where there is a tunnel: %q", err.Error())
		}
	}
	if warnings.Len() != 0 {
		t.Fatalf("a refusal also warned: %q", warnings.String())
	}
	// Only config values: nothing is handed out that needs protecting.
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets[1:]); err != nil || warnings.Len() != 0 {
		t.Fatalf("config only: %v %q", err, warnings.String())
	}
}

// leakControlProxy answers the two routes a registration uses, as the Phase
// proxy does for whoever holds its capability.
type leakControlProxy struct {
	mu       sync.Mutex
	requests int
	keyCalls int
	posts    int
	ids      []string
	kinds    []string
	full     bool
	// keyStatus and keyBody make the key request fail: with a status, or
	// with a body that is not the answer. stall holds every request back.
	keyStatus int
	keyBody   string
	stall     time.Duration
	// asked is who each key request said the command is, and stated who each
	// registration said.
	asked, stated []phaseproxy.InventoryIdentity
	// keyID names this fake's keys; empty is "fake-key".
	keyID string
	// interception is what the fake answers a command that asks whether its
	// interception is working: nil is a proxy for which it is. questions
	// counts how often it was asked.
	interception *remoteapi.InterceptionResponse
	questions    int
}

// reads sets what the fake answers: that its interception is working, or why not.
func (f *leakControlProxy) reads(working bool, reason string) {
	f.answers(remoteapi.InterceptionResponse{Working: working, Reason: reason})
}

func (f *leakControlProxy) answers(answer remoteapi.InterceptionResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	answer.SchemaVersion = 1
	f.interception = &answer
}

func (f *leakControlProxy) questionsAsked() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.questions
}

const leakTestCapability = "runtime-capability"

// newLeakControlProxy returns the fake and its address with the capability,
// as a runtime writes it into its state.
func newLeakControlProxy(t *testing.T) (*leakControlProxy, string) {
	t.Helper()
	key, err := censor.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	fake := &leakControlProxy{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("phase:"+leakTestCapability)) || r.URL.Host != "phase.invalid" {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		fake.mu.Lock()
		fake.requests++
		stall := fake.stall
		fake.mu.Unlock()
		if stall > 0 {
			time.Sleep(stall)
		}
		fake.mu.Lock()
		defer fake.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inventory/key":
			fake.keyCalls++
			if fake.keyStatus != 0 {
				w.WriteHeader(fake.keyStatus)
				return
			}
			if fake.keyBody != "" {
				_, _ = w.Write([]byte(fake.keyBody))
				return
			}
			var asked remoteapi.InventoryKeyRequest
			if json.NewDecoder(r.Body).Decode(&asked) != nil || asked.SchemaVersion != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fake.asked = append(fake.asked, phaseproxy.InventoryIdentity{Tenant: asked.Tenant, Login: asked.Login})
			_ = json.NewEncoder(w).Encode(remoteapi.InventoryKeyResponse{SchemaVersion: 1, Key: base64.StdEncoding.EncodeToString(key.LookupBytes()), ConfirmKey: base64.StdEncoding.EncodeToString(key.ConfirmBytes()), Format: censor.EntriesVersion, KeyID: fake.namedKey()})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inventory":
			fake.posts++
			if fake.full {
				w.WriteHeader(http.StatusInsufficientStorage)
				_, _ = w.Write([]byte(`{"error":{"code":"leak_inventory_full","message":"full"}}`))
				return
			}
			var request remoteapi.InventoryRequest
			if json.NewDecoder(r.Body).Decode(&request) != nil || len(request.IDKinds) != len(request.Entries) || request.KeyID != fake.namedKey() {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fake.stated = append(fake.stated, phaseproxy.InventoryIdentity{Tenant: request.Tenant, Login: request.Login})
			for index, raw := range request.Entries {
				entry, err := censor.ParseEntries(raw)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fake.ids = append(fake.ids, entry.Type+":"+entry.ID)
				fake.kinds = append(fake.kinds, request.IDKinds[index])
			}
			_ = json.NewEncoder(w).Encode(remoteapi.InventoryResponse{SchemaVersion: 1, Added: len(request.Entries)})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/interception":
			fake.questions++
			var request remoteapi.InterceptionRequest
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.SchemaVersion != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			answer := remoteapi.InterceptionResponse{SchemaVersion: 1, Working: true}
			if fake.interception != nil {
				answer = *fake.interception
			}
			_ = json.NewEncoder(w).Encode(answer)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return fake, strings.Replace(server.URL, "http://", "http://phase:"+leakTestCapability+"@", 1)
}

func (f *leakControlProxy) namedKey() string {
	if f.keyID == "" {
		return "fake-key"
	}
	return f.keyID
}

func (f *leakControlProxy) registered() (posts int, ids, kinds []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.posts, append([]string(nil), f.ids...), append([]string(nil), f.kinds...)
}

// hookProxyState writes the state a hook-managed proxy publishes: where it
// listens, and the process that runs it.
func hookProxyState(t *testing.T, directory, proxyURL string, pid int) {
	t.Helper()
	state := hookRuntimeState{
		Version: hookRuntimeStateVersion, Generation: "generation-leak", RuntimeFingerprint: "fingerprint",
		PID: pid, StartedAt: time.Now().UTC(), ProxyURL: proxyURL,
	}
	if err := writeOwnerOnlyJSON(filepath.Join(directory, hookRuntimeStateFile), state); err != nil {
		t.Fatal(err)
	}
}

// noSession leaves the process with no Phase AI session in its environment,
// as in a shell that does not load one, and a login that is not an Agent's.
func noSession(t *testing.T) {
	t.Helper()
	previous := leakguard.Environment
	leakguard.Environment = func(string) string { return "" }
	t.Cleanup(func() { leakguard.Environment = previous })
	t.Setenv("PHASE_SERVICE_TOKEN", "pss_service:v2:not-an-agent")
	proxyWarning = oncePerSource{}
	t.Cleanup(func() { proxyWarning = oncePerSource{} })
}

// handOut runs a command that hands out values with nothing reading the
// model traffic: a personal login goes ahead, an Agent login is refused.
func handOut(t *testing.T, backend phase.SecretsBackend) {
	t.Helper()
	err := protectSecrets(context.Background(), backend, leakTestSecrets)
	if _, agent := backend.(*phase.AgentBackend); agent {
		if !errors.Is(err, errLeakModelTrafficUnread) {
			t.Fatalf("an Agent login with nothing reading its model traffic: %v", err)
		}
	} else if err != nil {
		t.Fatalf("a personal login was refused: %v", err)
	}
}

// interceptionWorks has every proxy that takes a registration say its interception
// is working, for a test that stands in for the registration itself and has no
// proxy to ask.
func interceptionWorks(t *testing.T) {
	t.Helper()
	previous := leakInterception
	leakInterception = func(context.Context, leakguard.Proxy) (leakguard.Interception, error) {
		return leakguard.Interception{Working: true}, nil
	}
	t.Cleanup(func() { leakInterception = previous })
}

// closedAddress is a loopback address nothing listens on.
func closedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}

// A command in a shell that carries no proxy variables still registers what
// it hands out, with the proxy the harness hooks keep running: it finds that
// proxy through the runtime state, as phase ai status does.
func TestValuesAreRegisteredWithTheHookProxyWithoutProxyVariables(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	noSession(t)
	fake, proxyURL := newLeakControlProxy(t)
	// The harness was never started behind the hook proxy, so it has read
	// nothing of the harness's conversation, and says so when asked.
	fake.reads(false, leakguard.ReasonNotInPath)
	hookProxyState(t, directory, proxyURL, os.Getpid())
	warnings := captureLeakWarnings(t)

	found := leakguard.Locate()
	if len(found) != 1 || found[0].InSession() || found[0].Source != leakRuntimeSource || found[0].URL != proxyURL {
		t.Fatalf("the hook proxy was not found: %+v", found)
	}
	// A login that is not an Agent's: the id is the secret's key name.
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	// An Agent login registers there as well, and is then refused: the hook
	// proxy reads the traffic of commands in the Phase environment, not the
	// harness's own, so nothing reads this Agent's model traffic.
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); !errors.Is(err, errLeakModelTrafficUnread) {
		t.Fatalf("an Agent login with only the hook proxy: %v", err)
	}
	// So does a lease, under the lease's own id.
	lease := []byte(`[{"id":"ds-1","lease":{"id":"lease-123","credentials":[{"key":"DB_PASSWORD","value":"Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3"}]}}]`)
	if err := protectLeaseCredentials(context.Background(), lease); err != nil {
		t.Fatal(err)
	}
	posts, ids, kinds := fake.registered()
	if posts != 3 || !reflect.DeepEqual(ids, []string{"secret:STRIPE_KEY", "secret:STRIPE_KEY", "dynamic:lease-123"}) ||
		!reflect.DeepEqual(kinds, []string{remoteapi.InventoryIDKeyName, remoteapi.InventoryIDKeyName, remoteapi.InventoryIDPhase}) {
		t.Fatalf("%d registrations of %v as %v", posts, ids, kinds)
	}
	if fake.keyCalls != 1 {
		t.Fatalf("the key was fetched %d times in one process", fake.keyCalls)
	}
	if warnings.Len() != 0 {
		t.Fatalf("a registration that worked warned: %q", warnings.String())
	}
}

// With no proxy running, a command that hands out values pays two file
// checks: of the runtime state, and of the runtime lock, which is how a daemon
// that is starting or recycling is told from none. Nothing is read, nothing
// is called and nothing is waited for.
func TestWithNoProxyRunningACommandPaysTwoFileChecks(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	noSession(t)
	statePath := filepath.Join(directory, hookRuntimeStateFile)
	lockPath := filepath.Join(directory, hookRuntimeLockFile)
	checks, checked := 0, map[string]int{}
	previousStat := leakRuntimeStat
	leakRuntimeStat = func(path string) (os.FileInfo, error) {
		checks++
		checked[path]++
		if path != statePath && path != lockPath {
			t.Errorf("%s was looked at", path)
		}
		return previousStat(path)
	}
	t.Cleanup(func() { leakRuntimeStat = previousStat })
	calls := 0
	previousRegister := leakRegister
	leakRegister = func(ctx context.Context, proxy leakguard.Proxy, values []leakguard.Value) (leakguard.Result, error) {
		calls++
		return previousRegister(ctx, proxy, values)
	}
	t.Cleanup(func() { leakRegister = previousRegister })
	warnings := captureLeakWarnings(t)

	const commands = 200
	started := time.Now()
	for i := 0; i < commands; i++ {
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(started); checks != 2*commands || checked[statePath] != commands || checked[lockPath] != commands || calls != 0 || elapsed > 2*time.Second {
		t.Fatalf("%d commands made %d file checks (%v) and %d registrations in %v", commands, checks, checked, calls, elapsed)
	}
	if found := leakguard.Locate(); len(found) != 0 {
		t.Fatalf("a proxy was found where none runs: %+v", found)
	}

	// State left behind by a proxy that is gone names an address. Nothing is
	// sent there: the process that wrote it is not alive.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var connections atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	}()
	const deadPID = 1 << 30
	hookProxyState(t, directory, "http://phase:"+leakTestCapability+"@"+listener.Addr().String(), deadPID)
	for _, backend := range []phase.SecretsBackend{nil, &phase.AgentBackend{}} {
		handOut(t, backend)
	}
	// Nor is state used that this version does not read, or that is not a
	// runtime's own file.
	if err := writeOwnerOnlyJSON(statePath, map[string]any{"version": hookRuntimeStateVersion + 1, "generation": "g", "pid": os.Getpid(), "proxyUrl": "http://phase:" + leakTestCapability + "@" + listener.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	hookProxyState(t, directory, "http://phase:"+leakTestCapability+"@"+listener.Addr().String(), os.Getpid())
	if runtime.GOOS != "windows" {
		if err := os.Chmod(statePath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if calls != 0 || connections.Load() != 0 {
		t.Fatalf("%d registrations and %d connections to a proxy that is not running", calls, connections.Load())
	}
	// Nobody is warned: the Agent login is refused, and a personal login is
	// told nothing.
	if got := warnings.String(); got != "" {
		t.Fatalf("warnings: %q", got)
	}
}

// Runtime state that names an address nothing listens at is stale: its proxy
// is gone, or its process id went to another program. That is no proxy
// running, exactly as with no state at all: a human login hears nothing, and
// an Agent login is told once that nothing is protected. A warning there
// would be printed by every secrets command in every shell on the machine.
func TestStaleRuntimeStateIsNoProxyRunning(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	noSession(t)
	// The process that wrote the state looks alive, and nothing listens.
	stale := "http://phase:" + leakTestCapability + "@" + closedAddress(t)
	hookProxyState(t, directory, stale, os.Getpid())
	warnings := captureLeakWarnings(t)
	if found := leakguard.Locate(); len(found) != 1 || found[0].URL != stale {
		t.Fatalf("the state was not read: %+v", found)
	}
	started := time.Now()
	for i := 0; i < 3; i++ {
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatalf("a human login was refused: %v", err)
		}
	}
	if warnings.Len() != 0 {
		t.Fatalf("a human login was warned about a proxy that is not running: %q", warnings.String())
	}
	for i := 0; i < 2; i++ {
		handOut(t, &phase.AgentBackend{})
	}
	if err := protectValues(context.Background(), true, []leakguard.Value{{Type: "dynamic", ID: "lease-1", Value: leakTestSecrets[0].Value}}); !errors.Is(err, errLeakModelTrafficUnread) {
		t.Fatalf("an Agent's lease with nothing reading its model traffic: %v", err)
	}
	// Each of the six pays one dial and no more: at once where the system
	// refuses at once, the dial timeout where it is slow to, as Windows can
	// be. Half a second a command leaves room for that and is still no whole
	// timeout.
	if elapsed := time.Since(started); elapsed > 3*leakguard.Timeout {
		t.Fatalf("six commands with nothing listening took %v", elapsed)
	}
	withStale := warnings.String()

	// With no state file at all the same commands say the same.
	if err := os.Remove(filepath.Join(directory, hookRuntimeStateFile)); err != nil {
		t.Fatal(err)
	}
	warnings.Reset()
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		handOut(t, &phase.AgentBackend{})
	}
	if withStale != warnings.String() || withStale != "" {
		t.Fatalf("with stale state: %q\nwith no state:    %q", withStale, warnings.String())
	}

	// Inside a session nothing listening is still a failure: the session's
	// own proxy is meant to be there.
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": stale}
	leakguard.Environment = func(key string) string { return environment[key] }
	warnings.Reset()
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); !errors.Is(err, errLeakProtectionUnreachable) {
		t.Fatalf("an Agent login inside a session whose proxy is gone carried on: %v", err)
	}
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil || warnings.String() != leakProtectionWarning+"\n" {
		t.Fatalf("another login inside a session whose proxy is gone: %v %q", err, warnings.String())
	}
}

// Any other failure of the proxy found through the runtime state warns once
// and never refuses the command, whoever is logged in: the proxy runs and
// did not take the values, and the command may have nothing to do with an AI
// tool.
func TestAFailedRegistrationWithTheHookProxyWarnsOnceAndCarriesOn(t *testing.T) {
	for name, c := range map[string]struct {
		fail     func(*leakControlProxy)
		warning  string
		commands int
	}{
		"an HTTP error":                {func(f *leakControlProxy) { f.keyStatus = http.StatusInternalServerError }, leakProtectionWarning, 4},
		"a capability it refuses":      {func(f *leakControlProxy) { f.keyStatus = http.StatusProxyAuthRequired }, leakProtectionWarning, 4},
		"an answer that is not JSON":   {func(f *leakControlProxy) { f.keyBody = "<html>not the proxy</html>" }, leakProtectionWarning, 4},
		"an answer of another version": {func(f *leakControlProxy) { f.keyBody = `{"schemaVersion":9,"key":"AAAA","format":1}` }, leakProtectionWarning, 4},
		"a key that is no key":         {func(f *leakControlProxy) { f.keyBody = `{"schemaVersion":1,"key":"AAAA","format":1}` }, leakProtectionWarning, 4},
		// One command only: each waits out the whole timeout.
		"no answer in time": {func(f *leakControlProxy) { f.stall = leakguard.Timeout + 300*time.Millisecond }, leakProtectionWarning, 1},
		"a full inventory":  {func(f *leakControlProxy) { f.full = true }, leakInventoryFullWarning, 4},
	} {
		t.Run(name, func(t *testing.T) {
			directory := withHookRuntimeDirectory(t)
			noSession(t)
			fake, proxyURL := newLeakControlProxy(t)
			c.fail(fake)
			hookProxyState(t, directory, proxyURL, os.Getpid())
			warnings := captureLeakWarnings(t)
			// An Agent login is refused here whatever the proxy says: the hook
			// proxy does not read its model traffic. It is registered with all
			// the same, and says nothing of this proxy's failure.
			backends := []phase.SecretsBackend{nil, &phase.AgentBackend{}, nil, &phase.AgentBackend{}}
			for _, backend := range backends[:c.commands] {
				handOut(t, backend)
			}
			if got := warnings.String(); got != c.warning+"\n" || strings.Contains(got, "sk_live") {
				t.Fatalf("%d failed registrations warned %q", c.commands, got)
			}
			fake.mu.Lock()
			reached := fake.requests
			fake.mu.Unlock()
			if reached == 0 {
				t.Fatal("the proxy was never asked: the test shows nothing")
			}
			// The warning is said once; every command still tries to register.
			if posts, _, _ := fake.registered(); c.warning == leakInventoryFullWarning && posts != c.commands {
				t.Fatalf("%d of %d registrations reached the proxy", posts, c.commands)
			}
		})
	}
}

// Inside a session the session's own proxy comes first and decides for the
// command, as before. The proxy the harness hooks keep running is registered
// with as well: it reads the model traffic of the harnesses whose shells do
// not load the Phase environment, and a value handed out inside a session
// reaches those too. Before, only the session's proxy was told, and the other
// one never learnt the value.
func TestInsideASessionEveryProxyIsRegisteredWithAndTheSessionsDecides(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	noSession(t)
	hook, hookURL := newLeakControlProxy(t)
	hookProxyState(t, directory, hookURL, os.Getpid())
	session, sessionURL := newLeakControlProxy(t)
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": sessionURL}
	leakguard.Environment = func(key string) string { return environment[key] }
	checks := 0
	previousStat := leakRuntimeStat
	leakRuntimeStat = func(path string) (os.FileInfo, error) { checks++; return previousStat(path) }
	t.Cleanup(func() { leakRuntimeStat = previousStat })
	warnings := captureLeakWarnings(t)
	registrations := func(fake *leakControlProxy) int {
		posts, _, _ := fake.registered()
		return posts
	}
	// said returns what the commands since the last look printed, and lets
	// the next failure of each proxy be told again.
	said := func() string {
		got := warnings.String()
		warnings.Reset()
		proxyWarning = oncePerSource{}
		return got
	}
	agent, human := phase.SecretsBackend(&phase.AgentBackend{}), phase.SecretsBackend(nil)

	found := leakguard.Locate()
	if len(found) != 2 || !found[0].InSession() || found[1].InSession() || found[1].Source != leakRuntimeSource || found[1].URL != hookURL {
		t.Fatalf("inside a session with the hook proxy running: %+v", found)
	}
	// Both are told, under the same placeholder, at the cost of one look at
	// the hook proxy's state.
	checks = 0
	for _, backend := range []phase.SecretsBackend{agent, human} {
		if err := protectSecrets(context.Background(), backend, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	_, sessionIDs, _ := session.registered()
	_, hookIDs, _ := hook.registered()
	if want := []string{"secret:STRIPE_KEY", "secret:STRIPE_KEY"}; !reflect.DeepEqual(sessionIDs, want) || !reflect.DeepEqual(hookIDs, want) {
		t.Fatalf("the session's proxy was told of %v and the hook proxy of %v", sessionIDs, hookIDs)
	}
	if got := said(); got != "" || checks != 2 {
		t.Fatalf("two registrations that worked said %q after %d looks at the hook proxy's state", got, checks)
	}

	// The hook proxy fails. That is one line, once, which names it, and
	// refuses nobody: the session's proxy took the values.
	hook.mu.Lock()
	hook.full = true
	hook.mu.Unlock()
	for _, backend := range []phase.SecretsBackend{agent, human, agent} {
		if err := protectSecrets(context.Background(), backend, leakTestSecrets); err != nil {
			t.Fatalf("a failure of the hook proxy refused a command inside a session: %v", err)
		}
	}
	if got := said(); got != leakHookProxyFullWarning+"\n" || !strings.Contains(got, "hook-managed") || strings.Contains(got, "sk_live") {
		t.Fatalf("three commands with the hook proxy's inventory full said %q", got)
	}
	broken, brokenURL := newLeakControlProxy(t)
	broken.keyStatus = http.StatusInternalServerError
	hookProxyState(t, directory, brokenURL, os.Getpid())
	for _, backend := range []phase.SecretsBackend{agent, human} {
		if err := protectSecrets(context.Background(), backend, leakTestSecrets); err != nil {
			t.Fatalf("a failure of the hook proxy refused a command inside a session: %v", err)
		}
	}
	if got := said(); got != leakHookProxyWarning+"\n" || !strings.Contains(got, "hook-managed") {
		t.Fatalf("two commands with the hook proxy failing said %q", got)
	}
	// Its state names an address nothing listens at: no proxy runs there,
	// and nothing is said.
	hookProxyState(t, directory, "http://phase:"+leakTestCapability+"@"+closedAddress(t), os.Getpid())
	for _, backend := range []phase.SecretsBackend{agent, human} {
		if err := protectSecrets(context.Background(), backend, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	if got := said(); got != "" || registrations(session) != 9 {
		t.Fatalf("stale state of the hook proxy, inside a session: %q, and %d registrations with the session's proxy", got, registrations(session))
	}

	// The session's proxy stops answering. An Agent login is refused, as
	// before, and before any other proxy is spoken to.
	hook.mu.Lock()
	hook.full = false
	hook.mu.Unlock()
	hookProxyState(t, directory, hookURL, os.Getpid())
	environment["HTTPS_PROXY"] = "http://phase:" + leakTestCapability + "@" + closedAddress(t)
	told := registrations(hook)
	err := protectSecrets(context.Background(), agent, leakTestSecrets)
	if !errors.Is(err, errLeakProtectionUnreachable) {
		t.Fatalf("an Agent login inside a session carried on without leak protection: %v", err)
	}
	if got := said(); got != "" || registrations(hook) != told {
		t.Fatalf("a refused command said %q and made %d registrations with the hook proxy", got, registrations(hook)-told)
	}
	// Any other login is warned, as before, and carries on. What it hands
	// out is still registered with the hook proxy.
	if err := protectSecrets(context.Background(), human, leakTestSecrets); err != nil {
		t.Fatalf("another login inside a session was refused: %v", err)
	}
	if got := said(); got != leakProtectionWarning+"\n" || registrations(hook) != told+1 {
		t.Fatalf("another login with the session's proxy down said %q and made %d registrations with the hook proxy", got, registrations(hook)-told)
	}
	// Both fail: the session's line as ever, and the hook proxy's own.
	hook.mu.Lock()
	hook.full = true
	hook.mu.Unlock()
	if err := protectSecrets(context.Background(), human, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	if got := said(); got != leakProtectionWarning+"\n"+leakHookProxyFullWarning+"\n" {
		t.Fatalf("another login with both proxies failing said %q", got)
	}
}

// In a shell that loads the environment of the proxy the harness hooks keep
// running, that proxy is the session's own, and the runtime state names the
// same one. It is one proxy: it is registered with once, and what a failure
// means is what it means for a session's proxy.
//
// It is not a proxy that reads the harness's model traffic, though: the
// harness was never started behind it. So an Agent login is handed values
// there only while the tunnel reads that traffic. Before, the shell of Claude
// Code or OpenCode counted as a session phase ai run opened, and an Agent got
// its values with nothing reading what the harness sent to its model. Found
// by running the CLI as an Agent inside Claude Code with the tunnel down.
func TestTheHookProxyAsTheSessionsOwnIsRegisteredWithOnce(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	noSession(t)
	hook, hookURL := newLeakControlProxy(t)
	hook.reads(false, leakguard.ReasonNotInPath)
	hookProxyState(t, directory, hookURL, os.Getpid())
	// A running daemon holds its runtime lock beside the state it publishes.
	lock := hookRuntimeLock{Version: hookRuntimeStateVersion, Generation: "generation-leak", PID: os.Getpid(), CreatedAt: time.Now().UTC()}
	if err := writeOwnerOnlyJSON(filepath.Join(directory, hookRuntimeLockFile), lock); err != nil {
		t.Fatal(err)
	}
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": hookURL}
	leakguard.Environment = func(key string) string { return environment[key] }
	warnings := captureLeakWarnings(t)

	if found := leakguard.Locate(); len(found) != 1 || !found[0].InSession() || found[0].URL != hookURL {
		t.Fatalf("a session whose proxy the runtime state names too: %+v", found)
	}
	withTunnelStateDirectory(t)
	tunnelCaptures(t, false)
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); !errors.Is(err, errLeakModelTrafficUnread) {
		t.Fatalf("an Agent login in a harness shell, with nothing reading the harness's model traffic: %v", err)
	}
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	if posts, _, _ := hook.registered(); posts != 2 || warnings.Len() != 0 {
		t.Fatalf("two commands made %d registrations and said %q", posts, warnings.String())
	}
	hook.mu.Lock()
	hook.full = true
	hook.mu.Unlock()
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); !errors.Is(err, errLeakInventoryFull) {
		t.Fatalf("an Agent login inside the session carried on: %v", err)
	}
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatalf("another login inside the session was refused: %v", err)
	}
	// One line, in the session's words: the proxy is not also spoken of as
	// another one.
	if got := warnings.String(); got != leakInventoryFullWarning+"\n" {
		t.Fatalf("the commands said %q", got)
	}
	if posts, _, _ := hook.registered(); posts != 4 {
		t.Fatalf("four commands made %d registrations", posts)
	}

	// With the tunnel capturing, the engine reads the harness's model traffic,
	// and the Agent in that same shell is handed its values.
	hook.mu.Lock()
	hook.full = false
	hook.mu.Unlock()
	tunnelDirectory := withTunnelStateDirectory(t)
	_, engineURL := newLeakControlProxy(t)
	engineProxyState(t, tunnelDirectory, engineURL, os.Getpid())
	tunnelCaptures(t, true)
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); err != nil {
		t.Fatalf("an Agent login in a harness shell, with the tunnel reading: %v", err)
	}
	// And a session phase ai run opened, whose proxy is its own, needs no tunnel.
	tunnelCaptures(t, false)
	_, sessionURL := newLeakControlProxy(t)
	environment["HTTPS_PROXY"] = sessionURL
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); err != nil {
		t.Fatalf("an Agent login inside a session phase ai run opened: %v", err)
	}
}

// leakTestProxy is what the source this file adds finds: nothing, unless a
// test sets it. It stands in for one more proxy that runs on the machine,
// without the files a real source reads.
var leakTestProxy string

const leakTestSource = "test"

func init() {
	leakguard.AddSource(leakguard.Source{Name: leakTestSource, Find: func() (string, bool) { return leakTestProxy, leakTestProxy != "" }})
}

// Outside a session every proxy found is tried, whatever became of the ones
// before it. One that nothing listens at is no proxy, and is passed over in
// silence. One that failed is named, since another may have taken the
// values. Only when none of them runs is there no proxy.
func TestOutsideASessionEveryProxyFoundIsTried(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	noSession(t)
	hook, hookURL := newLeakControlProxy(t)
	other, otherURL := newLeakControlProxy(t)
	hook.reads(false, leakguard.ReasonNotInPath)
	other.reads(false, leakguard.ReasonNotInPath)
	t.Cleanup(func() { leakTestProxy = "" })
	warnings := captureLeakWarnings(t)
	registrations := func(fake *leakControlProxy) int {
		posts, _, _ := fake.registered()
		return posts
	}
	said := func() string {
		got := warnings.String()
		warnings.Reset()
		proxyWarning = oncePerSource{}
		return got
	}
	stale := func() string { return "http://phase:" + leakTestCapability + "@" + closedAddress(t) }
	run := func() {
		t.Helper()
		// Neither proxy reads the Agent's model traffic: it is registered
		// with both and refused, and the personal login goes ahead.
		for _, backend := range []phase.SecretsBackend{nil, &phase.AgentBackend{}} {
			handOut(t, backend)
		}
	}

	// Both run: both are told.
	hookProxyState(t, directory, hookURL, os.Getpid())
	leakTestProxy = otherURL
	if found := leakguard.Locate(); len(found) != 2 || found[0].Source != leakRuntimeSource || found[1].Source != leakTestSource || found[0].InSession() || found[1].InSession() {
		t.Fatalf("the proxies found: %+v", found)
	}
	run()
	if got := said(); got != "" || registrations(hook) != 2 || registrations(other) != 2 {
		t.Fatalf("with both running: %q, %d and %d registrations", got, registrations(hook), registrations(other))
	}
	// The first one's state is stale. Before, the command stopped there, and
	// the proxy that runs was never told.
	hookProxyState(t, directory, stale(), os.Getpid())
	run()
	if got := said(); got != "" || registrations(other) != 4 {
		t.Fatalf("with the first proxy gone: %q, %d registrations with the one that runs", got, registrations(other))
	}
	// The first one fails. It is named, and the other is told all the same.
	hook.mu.Lock()
	hook.full = true
	hook.mu.Unlock()
	hookProxyState(t, directory, hookURL, os.Getpid())
	run()
	if got := said(); got != leakHookProxyFullWarning+"\n" || registrations(other) != 6 {
		t.Fatalf("with the first proxy's inventory full: %q, %d registrations with the other", got, registrations(other))
	}
	// A source this file knows no words for speaks in the general ones.
	hook.mu.Lock()
	hook.full = false
	hook.mu.Unlock()
	other.mu.Lock()
	other.full = true
	other.mu.Unlock()
	run()
	if got := said(); got != leakInventoryFullWarning+"\n" || registrations(hook) != 6 {
		t.Fatalf("with the other proxy's inventory full: %q, %d registrations with the hook proxy", got, registrations(hook))
	}
	hook.mu.Lock()
	hook.full = true
	hook.mu.Unlock()
	// The later one is gone and the first fails: still named, since it is one
	// of the proxies the command found.
	leakTestProxy = stale()
	run()
	if got := said(); got != leakHookProxyFullWarning+"\n" {
		t.Fatalf("with the first proxy's inventory full and the other gone: %q", got)
	}
	// None of them runs: no proxy, as with none found, and nobody is warned.
	hookProxyState(t, directory, stale(), os.Getpid())
	run()
	run()
	if got := said(); got != "" {
		t.Fatalf("with neither proxy running: %q", got)
	}
	// A proxy found on its own speaks as before, in the general words.
	leakTestProxy = ""
	hookProxyState(t, directory, hookURL, os.Getpid())
	run()
	if got := said(); got != leakInventoryFullWarning+"\n" {
		t.Fatalf("with the hook proxy on its own, its inventory full: %q", got)
	}
}

// hookDaemonLock writes the lock a hook daemon holds: the process that runs
// it, when it started, and when it last withdrew its state to recycle its
// session.
func hookDaemonLock(t *testing.T, directory string, pid int, created, recycling time.Time) {
	t.Helper()
	lock := hookRuntimeLock{Version: hookRuntimeStateVersion, Generation: "generation-leak", PID: pid, CreatedAt: created.UTC()}
	if !recycling.IsZero() {
		lock.RecyclingAt = recycling.UTC()
	}
	if err := writeOwnerOnlyJSON(filepath.Join(directory, hookRuntimeLockFile), lock); err != nil {
		t.Fatal(err)
	}
}

// publishHookProxyStateLater writes the state a daemon publishes when its
// session is ready, after a moment: the daemon coming back from a recycle.
func publishHookProxyStateLater(t *testing.T, directory, proxyURL string, after time.Duration) {
	t.Helper()
	published := make(chan error, 1)
	go func() {
		time.Sleep(after)
		published <- writeOwnerOnlyJSON(filepath.Join(directory, hookRuntimeStateFile), hookRuntimeState{
			Version: hookRuntimeStateVersion, Generation: "generation-leak", RuntimeFingerprint: "fingerprint",
			PID: os.Getpid(), StartedAt: time.Now().UTC(), ProxyURL: proxyURL,
		})
	}()
	t.Cleanup(func() {
		if err := <-published; err != nil {
			t.Error(err)
		}
	})
}

// While the hook daemon recycles its session there is no proxy to register
// with for some seconds: its listener is closed, and then its state is gone.
// A value handed out then is registered once the daemon is back. Before, the
// gap was taken for no proxy running: the value went out, and the daemon,
// which comes back with its inventory, never learnt it.
func TestValuesHandedOutWhileTheDaemonRecyclesAreRegistered(t *testing.T) {
	for name, c := range map[string]struct {
		// stale leaves the daemon's state where it was, naming an address
		// nothing listens at any more: the first seconds of a recycle.
		stale bool
		// created is how long ago the daemon started, and recycling how long
		// ago it last said it withdrew its state (negative: never).
		created, recycling time.Duration
	}{
		// In the order a recycle goes through them.
		"its listener is closed and nothing says so yet":  {true, time.Hour, -1},
		"it says it is recycling, its state still there":  {true, time.Hour, 0},
		"its state is withdrawn":                          {false, time.Hour, 0},
		"it recycled before and is at it again":           {true, time.Hour, time.Hour},
		"it is starting":                                  {false, time.Second, -1},
		"it is starting, an earlier daemon's state there": {true, time.Second, -1},
	} {
		for login, backend := range map[string]phase.SecretsBackend{"an Agent login": &phase.AgentBackend{}, "another login": nil} {
			t.Run(name+", "+login, func(t *testing.T) {
				directory := withHookRuntimeDirectory(t)
				noSession(t)
				fake, proxyURL := newLeakControlProxy(t)
				fake.reads(false, leakguard.ReasonNotInPath)
				warnings := captureLeakWarnings(t)
				var recycling time.Time
				if c.recycling >= 0 {
					recycling = time.Now().Add(-c.recycling)
				}
				hookDaemonLock(t, directory, os.Getpid(), time.Now().Add(-c.created), recycling)
				if c.stale {
					hookProxyState(t, directory, "http://phase:"+leakTestCapability+"@"+closedAddress(t), os.Getpid())
				}
				publishHookProxyStateLater(t, directory, proxyURL, 150*time.Millisecond)

				// An Agent login waits for the daemon and registers with it like
				// anyone, and is then refused: the hook proxy does not read its
				// model traffic.
				started := time.Now()
				err := protectSecrets(context.Background(), backend, leakTestSecrets)
				if _, agent := backend.(*phase.AgentBackend); agent {
					if !errors.Is(err, errLeakModelTrafficUnread) {
						t.Fatalf("an Agent login with only the hook proxy: %v", err)
					}
				} else if err != nil {
					t.Fatalf("the command was refused: %v", err)
				}
				elapsed := time.Since(started)
				posts, ids, _ := fake.registered()
				if posts != 1 || !reflect.DeepEqual(ids, []string{"secret:STRIPE_KEY"}) {
					t.Fatalf("%d registrations of %v reached the daemon once it was back", posts, ids)
				}
				if warnings.Len() != 0 {
					t.Fatalf("a registration that worked said %q", warnings.String())
				}
				if elapsed < 100*time.Millisecond || elapsed > leakguard.Timeout+500*time.Millisecond {
					t.Fatalf("the command waited %v for a daemon that was back after 150ms", elapsed)
				}
			})
		}
	}
}

// A daemon that is not back in time is a proxy that could not be reached: the
// command says so once and carries on, as for any other failed registration
// with the hook proxy. It is never taken for no proxy running.
func TestADaemonThatDoesNotComeBackInTimeIsUnreachable(t *testing.T) {
	for name, stale := range map[string]bool{"its state is withdrawn": false, "its listener is closed and nothing says so yet": true} {
		t.Run(name, func(t *testing.T) {
			directory := withHookRuntimeDirectory(t)
			noSession(t)
			warnings := captureLeakWarnings(t)
			if stale {
				// The daemon started an hour ago and still owns the state it
				// published; nothing listens where the state points.
				hookDaemonLock(t, directory, os.Getpid(), time.Now().Add(-time.Hour), time.Time{})
				hookProxyState(t, directory, "http://phase:"+leakTestCapability+"@"+closedAddress(t), os.Getpid())
			} else {
				hookDaemonLock(t, directory, os.Getpid(), time.Now().Add(-time.Hour), time.Now())
			}
			if found := leakguard.Locate(); len(found) != 1 || found[0].InSession() || found[0].Source != leakRuntimeSource {
				t.Fatalf("a daemon that is recycling was not found: %+v", found)
			}
			for _, backend := range []phase.SecretsBackend{&phase.AgentBackend{}, nil} {
				started := time.Now()
				handOut(t, backend)
				if elapsed := time.Since(started); elapsed < leakguard.Timeout*8/10 || elapsed > 3*leakguard.Timeout {
					t.Fatalf("the command waited %v for the daemon, not about %v", elapsed, leakguard.Timeout)
				}
			}
			// One line for the process, and it is not the one for no proxy.
			if got := warnings.String(); got != leakProtectionWarning+"\n" || strings.Contains(got, "sk_live") {
				t.Fatalf("the commands said %q", got)
			}
			// Only config values: there is nothing to register, so nothing is
			// waited for.
			started := time.Now()
			if err := protectSecrets(context.Background(), nil, leakTestSecrets[1:]); err != nil || time.Since(started) > leakguard.Timeout/2 {
				t.Fatalf("a command with nothing to protect: %v after %v", err, time.Since(started))
			}
		})
	}
}

// A lock that does not say a daemon is on its way costs no wait: its process
// is gone, or it has claimed to start or recycle for longer than either takes
// and published no state, or the state there is not its own.
//
// Where live state points at an address nothing listens at, each command
// still pays one dial. That is over at once on most systems and after the dial
// timeout, a fraction of a second, where the system is slow to refuse, as
// Windows can be. A wait for the daemon would be a whole second a command, so
// those commands are allowed half of that each, which tells the two apart
// without counting on a quick refusal. The others dial nothing and are held
// to costing next to nothing.
func TestALockThatSaysNothingIsOnItsWayCostsNoWait(t *testing.T) {
	const deadPID = 1 << 30
	type leftState struct {
		pid        int
		generation string
	}
	for name, c := range map[string]struct {
		pid       int
		created   time.Duration
		recycling time.Duration
		state     *leftState
	}{
		"its process is gone":                           {deadPID, time.Second, time.Second, nil},
		"its process is gone and its state was left":    {deadPID, time.Second, time.Second, &leftState{deadPID, "generation-leak"}},
		"it started long ago and has no state":          {os.Getpid(), time.Hour, -1, nil},
		"it recycled long ago and has no state":         {os.Getpid(), time.Hour, 3 * hookStartTimeout, nil},
		"it has no process yet":                         {0, time.Second, -1, nil},
		"the state is another daemon's, long gone":      {os.Getpid(), time.Hour, -1, &leftState{os.Getpid(), "another-generation"}},
		"the state names another process than the lock": {os.Getpid(), time.Hour, -1, &leftState{os.Getppid(), "generation-leak"}},
	} {
		t.Run(name, func(t *testing.T) {
			directory := withHookRuntimeDirectory(t)
			noSession(t)
			warnings := captureLeakWarnings(t)
			var recycling time.Time
			if c.recycling >= 0 {
				recycling = time.Now().Add(-c.recycling)
			}
			hookDaemonLock(t, directory, c.pid, time.Now().Add(-c.created), recycling)
			if c.state != nil {
				// Nothing listens where the state points.
				state := hookRuntimeState{
					Version: hookRuntimeStateVersion, Generation: c.state.generation, RuntimeFingerprint: "fingerprint",
					PID: c.state.pid, StartedAt: time.Now().UTC(), ProxyURL: "http://phase:" + leakTestCapability + "@" + closedAddress(t),
				}
				if err := writeOwnerOnlyJSON(filepath.Join(directory, hookRuntimeStateFile), state); err != nil {
					t.Fatal(err)
				}
			}
			const commands = 10
			started := time.Now()
			for i := 0; i < commands/2; i++ {
				for _, backend := range []phase.SecretsBackend{nil, &phase.AgentBackend{}} {
					handOut(t, backend)
				}
			}
			allowed := leakguard.Timeout / 2
			if c.state != nil && c.state.pid != deadPID {
				allowed = commands * leakguard.Timeout / 2
			}
			if elapsed := time.Since(started); elapsed > allowed {
				t.Fatalf("%d commands took %v, over %v: they waited for a daemon that is not coming", commands, elapsed, allowed)
			}
			// No proxy runs: the Agent login is refused, nobody is warned.
			if got := warnings.String(); got != "" {
				t.Fatalf("the commands said %q", got)
			}
		})
	}
}

// A session whose proxy address is that of a hook daemon that is gone does
// not register with whatever now listens there: an Agent login is refused.
func TestSessionProxyOfADeadDaemonIsNotTrusted(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	var connections atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = connection.Close()
		}
	}()
	proxyURL := "http://phase:capability@" + listener.Addr().String()
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": proxyURL}
	previous := leakguard.Environment
	leakguard.Environment = func(key string) string { return environment[key] }
	t.Cleanup(func() { leakguard.Environment = previous })

	exited := exec.Command(os.Args[0], "-test.run=^$")
	if err := exited.Run(); err != nil {
		t.Fatal(err)
	}
	deadPID := exited.Process.Pid
	hookProxyState(t, directory, proxyURL, deadPID)
	lock := hookRuntimeLock{Version: hookRuntimeStateVersion, Generation: "generation-leak", PID: deadPID, CreatedAt: time.Now().UTC()}
	if err := writeOwnerOnlyJSON(filepath.Join(directory, hookRuntimeLockFile), lock); err != nil {
		t.Fatal(err)
	}

	proxies := leakLocate()
	if len(proxies) == 0 || !proxies[0].InSession() || proxies[0].URL != "" {
		t.Fatalf("located %+v; want the session with no address to trust", proxies)
	}
	captureLeakWarnings(t)
	err = protectValues(context.Background(), true, []leakguard.Value{{Type: "secret", ID: "STRIPE_KEY", Value: leakTestSecrets[0].Value}})
	if !errors.Is(err, errLeakProtectionUnreachable) {
		t.Fatalf("an Agent login got %v, want it refused", err)
	}
	if connections.Load() != 0 {
		t.Fatal("values were sent to the listener at a dead daemon's address")
	}

	// While the daemon that owns the address runs, the session is trusted.
	hookProxyState(t, directory, proxyURL, os.Getpid())
	lock.PID = os.Getpid()
	if err := writeOwnerOnlyJSON(filepath.Join(directory, hookRuntimeLockFile), lock); err != nil {
		t.Fatal(err)
	}
	if proxies := leakLocate(); len(proxies) == 0 || proxies[0].URL != proxyURL {
		t.Fatalf("a live daemon's session proxy was not trusted: %+v", proxies)
	}
}

// A command tells the proxy it finds who it is itself, on the key request and
// with every registration. A command that cannot tell states nothing.
func TestACommandStatesItsOwnLoginToTheProxyItFinds(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	noSession(t)
	fake, proxyURL := newLeakControlProxy(t)
	hookProxyState(t, directory, proxyURL, os.Getpid())
	mine := phaseproxy.NewInventoryIdentity("https://console.test", "org-of-the-command", phaseproxy.InventoryLoginUser, "account-1")
	who := mine
	asked := 0
	previous := leakIdentity
	leakIdentity = func(context.Context) phaseproxy.InventoryIdentity { asked++; return who }
	t.Cleanup(func() { leakIdentity = previous })
	lease := []byte(`[{"id":"ds-1","lease":{"id":"lease-123","credentials":[{"key":"DB_PASSWORD","value":"Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3"}]}}]`)
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	if err := protectLeaseCredentials(context.Background(), lease); err != nil {
		t.Fatal(err)
	}
	who = phaseproxy.InventoryIdentity{}
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if !reflect.DeepEqual(fake.asked, []phaseproxy.InventoryIdentity{mine, {}}) || !reflect.DeepEqual(fake.stated, []phaseproxy.InventoryIdentity{mine, mine, {}}) {
		t.Fatalf("key requests as %+v, registrations as %+v", fake.asked, fake.stated)
	}
	// With nothing to register, and with no proxy, nobody is asked who they are.
	asked = 0
	if err := protectSecrets(context.Background(), nil, nil); err != nil || asked != 0 {
		t.Fatalf("a command with nothing to register asked who it is: %v", err)
	}
	if err := os.Remove(filepath.Join(directory, hookRuntimeStateFile)); err != nil {
		t.Fatal(err)
	}
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil || asked != 0 {
		t.Fatalf("a command with no proxy asked who it is: %v", err)
	}
}

// End to end: an Agent token in a command's environment, and another login's
// proxy. The command says it is the Agent the Console says its token is.
func TestAnAgentCommandStatesWhoTheConsoleSaysItsTokenIs(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	directory := withHookRuntimeDirectory(t)
	fake, proxyURL := newLeakControlProxy(t)
	fake.reads(false, leakguard.ReasonNotInPath)
	hookProxyState(t, directory, proxyURL, os.Getpid())
	proxyWarning = oncePerSource{}
	// The hook proxy is told who the command is before the command is
	// refused: nothing reads this Agent's model traffic.
	if _, stderr, err := runPhaseCommand(t, "", "secrets", "export", "--app-id", "app-orders", "--format", "json"); !errors.Is(err, errLeakModelTrafficUnread) {
		t.Fatalf("%v %s", err, stderr)
	}
	want := phaseproxy.NewInventoryIdentity(console.server.URL, "org-orders", phaseproxy.InventoryLoginAgent, "agent-orders")
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if !want.Known() || len(fake.stated) == 0 {
		t.Fatalf("%d registrations reached the proxy", len(fake.stated))
	}
	for _, stated := range append(append([]phaseproxy.InventoryIdentity{}, fake.asked...), fake.stated...) {
		if stated != want {
			t.Fatalf("the command said it is %q of %q", stated.Login, stated.Tenant)
		}
	}
}

// withTunnelStateDirectory gives the test a phase up state directory of its
// own, with no engine's state in it.
func withTunnelStateDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	original := tunnelStateDirectory
	tunnelStateDirectory = func() (string, error) { return directory, nil }
	t.Cleanup(func() { tunnelStateDirectory = original })
	return directory
}

// tunnelCaptures says whether the helper is sending this machine's traffic to
// the engine, for the test: no test asks a real helper.
func tunnelCaptures(t *testing.T, capturing bool) {
	t.Helper()
	original := tunnelCapturing
	tunnelCapturing = func() bool { return capturing }
	t.Cleanup(func() { tunnelCapturing = original })
}

// engineProxyState writes the state a phase up engine keeps while its proxy
// serves a session: where the proxy listens, and the process that runs it. The
// tunnel is capturing for it, as it is once phase up has finished, unless the
// test says otherwise afterwards.
func engineProxyState(t *testing.T, directory, proxyURL string, pid int) {
	t.Helper()
	tunnelCaptures(t, true)
	// A question sent through the tunnel reaches the engine while the tunnel
	// captures, and nothing while it doesn't.
	previous := leakThroughTunnel
	leakThroughTunnel = func(ctx context.Context) (leakguard.Interception, error) {
		if !tunnelCapturing() {
			return leakguard.Interception{}, leakguard.ErrNotThroughTunnel
		}
		return leakguard.Proxy{URL: proxyURL}.Interception(ctx)
	}
	t.Cleanup(func() { leakThroughTunnel = previous })
	state := engine.ProxyState{Version: engine.ProxyStateVersion, PID: pid, Started: time.Now().UTC(), ProxyURL: proxyURL}
	if err := writeOwnerOnlyJSON(engine.ProxyStatePath(directory), state); err != nil {
		t.Fatal(err)
	}
}

// With only phase up running there is no session and no hook-managed proxy.
// A command still registers what it hands out, with the engine's proxy: that
// is the proxy that reads the model traffic of the tools on this machine.
func TestValuesAreRegisteredWithThePhaseUpEngine(t *testing.T) {
	withHookRuntimeDirectory(t)
	directory := withTunnelStateDirectory(t)
	noSession(t)
	fake, proxyURL := newLeakControlProxy(t)
	engineProxyState(t, directory, proxyURL, os.Getpid())
	warnings := captureLeakWarnings(t)

	found := leakguard.Locate()
	if len(found) != 1 || found[0].InSession() || found[0].Source != leakTunnelSource || found[0].URL != proxyURL {
		t.Fatalf("the engine's proxy was not found: %+v", found)
	}
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	lease := []byte(`[{"id":"ds-1","lease":{"id":"lease-123","credentials":[{"key":"DB_PASSWORD","value":"Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3"}]}}]`)
	if err := protectLeaseCredentials(context.Background(), lease); err != nil {
		t.Fatal(err)
	}
	posts, ids, kinds := fake.registered()
	if posts != 3 || !reflect.DeepEqual(ids, []string{"secret:STRIPE_KEY", "secret:STRIPE_KEY", "dynamic:lease-123"}) ||
		!reflect.DeepEqual(kinds, []string{remoteapi.InventoryIDKeyName, remoteapi.InventoryIDKeyName, remoteapi.InventoryIDPhase}) {
		t.Fatalf("%d registrations of %v as %v", posts, ids, kinds)
	}
	if fake.keyCalls != 1 {
		t.Fatalf("the key was fetched %d times in one process", fake.keyCalls)
	}
	if warnings.Len() != 0 {
		t.Fatalf("a registration that worked warned: %q", warnings.String())
	}
}

// An engine that runs is not a tunnel that captures: it takes the values a
// command registers while the helper has stepped aside, has not started yet, or
// has turned it away, and then nothing it holds is looked for in any traffic.
// An Agent login is refused there, with a line that points at phase status, and
// the values are registered all the same, for when the tunnel is back. A
// personal login is handed its values, and told nothing.
func TestAnEngineTheTunnelIsNotCapturingForReadsNothing(t *testing.T) {
	hookDirectory := withHookRuntimeDirectory(t)
	directory := withTunnelStateDirectory(t)
	noSession(t)
	up, upURL := newLeakControlProxy(t)
	// An engine that is sent no traffic has read nothing, and says so.
	up.reads(false, leakguard.ReasonNotInPath)
	engineProxyState(t, directory, upURL, os.Getpid())
	tunnelCaptures(t, false)
	warnings := captureLeakWarnings(t)
	registrations := func(fake *leakControlProxy) int {
		posts, _, _ := fake.registered()
		return posts
	}

	err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets)
	if !errors.Is(err, errLeakTunnelNotCapturing) {
		t.Fatalf("an Agent login with the tunnel capturing nothing was handed values: %v", err)
	}
	if !strings.Contains(err.Error(), "phase status") || strings.Contains(err.Error(), "sk_live") || strings.Count(err.Error(), "\n") != 0 {
		t.Fatalf("the refusal is not one clear line: %q", err.Error())
	}
	if registrations(up) != 1 {
		t.Fatalf("the engine was sent %d registrations: the values are for it to hold when the tunnel is back", registrations(up))
	}
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
		t.Fatalf("a personal login was refused: %v", err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("it said %q", warnings.String())
	}
	// The hook proxy takes them too, and is no reader of model traffic either.
	hook, hookURL := newLeakControlProxy(t)
	hook.reads(false, leakguard.ReasonNotInPath)
	hookProxyState(t, hookDirectory, hookURL, os.Getpid())
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); !errors.Is(err, errLeakTunnelNotCapturing) {
		t.Fatalf("with the hook proxy running as well: %v", err)
	}
	// Inside a session the session's own proxy reads it, whatever the tunnel does.
	_, sessionURL := newLeakControlProxy(t)
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": sessionURL}
	leakguard.Environment = func(key string) string { return environment[key] }
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); err != nil {
		t.Fatalf("inside a session: %v", err)
	}
	// And once the tunnel captures, and the engine has read the tool's
	// conversation, outside one as well.
	leakguard.Environment = func(string) string { return "" }
	tunnelCaptures(t, true)
	up.reads(true, "")
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); err != nil {
		t.Fatalf("with the tunnel capturing: %v", err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("it said %q", warnings.String())
	}
}

// With no engine running, a command that hands out values pays one check of
// the engine's one file on top of the hook proxy's two: nothing is read, and
// nothing is called. Nor is state used that names no running engine, or that
// is not an engine's own file.
func TestWithNoEngineRunningACommandPaysOneFileCheckForPhaseUp(t *testing.T) {
	hookDirectory := withHookRuntimeDirectory(t)
	directory := withTunnelStateDirectory(t)
	noSession(t)
	statePath := engine.ProxyStatePath(directory)
	checks, hookChecks := 0, 0
	previousStat, previousHookStat := leakTunnelStat, leakRuntimeStat
	leakTunnelStat = func(path string) (os.FileInfo, error) {
		checks++
		if path != statePath {
			t.Errorf("%s was looked at", path)
		}
		return previousStat(path)
	}
	leakRuntimeStat = func(path string) (os.FileInfo, error) {
		hookChecks++
		if path != filepath.Join(hookDirectory, hookRuntimeStateFile) && path != filepath.Join(hookDirectory, hookRuntimeLockFile) {
			t.Errorf("%s was looked at", path)
		}
		return previousHookStat(path)
	}
	t.Cleanup(func() { leakTunnelStat, leakRuntimeStat = previousStat, previousHookStat })
	calls := 0
	previousRegister := leakRegister
	leakRegister = func(ctx context.Context, proxy leakguard.Proxy, values []leakguard.Value) (leakguard.Result, error) {
		calls++
		return previousRegister(ctx, proxy, values)
	}
	t.Cleanup(func() { leakRegister = previousRegister })
	warnings := captureLeakWarnings(t)

	const commands = 200
	started := time.Now()
	for i := 0; i < commands; i++ {
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(started); checks != commands || hookChecks != 2*commands || calls != 0 || elapsed > 2*time.Second {
		t.Fatalf("%d commands made %d and %d file checks and %d registrations in %v", commands, checks, hookChecks, calls, elapsed)
	}
	if found := leakguard.Locate(); len(found) != 0 {
		t.Fatalf("a proxy was found where none runs: %+v", found)
	}

	// State left behind by an engine that is gone names an address. Nothing is
	// sent there: the process that wrote it is not alive.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var connections atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	}()
	proxyURL := "http://phase:" + leakTestCapability + "@" + listener.Addr().String()
	const deadPID = 1 << 30
	engineProxyState(t, directory, proxyURL, deadPID)
	for _, backend := range []phase.SecretsBackend{nil, &phase.AgentBackend{}} {
		handOut(t, backend)
	}
	// A version this build does not read, and a state that names no proxy.
	for _, state := range []map[string]any{
		{"version": engine.ProxyStateVersion + 1, "pid": os.Getpid(), "proxyUrl": proxyURL},
		{"version": engine.ProxyStateVersion, "pid": os.Getpid()},
	} {
		if err := writeOwnerOnlyJSON(statePath, state); err != nil {
			t.Fatal(err)
		}
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		// A file others can read, and a link to a state kept somewhere else.
		engineProxyState(t, directory, proxyURL, os.Getpid())
		if err := os.Chmod(statePath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
		elsewhere := t.TempDir()
		engineProxyState(t, elsewhere, proxyURL, os.Getpid())
		if err := os.Remove(statePath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(engine.ProxyStatePath(elsewhere), statePath); err != nil {
			t.Fatal(err)
		}
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if calls != 0 || connections.Load() != 0 {
		t.Fatalf("%d registrations and %d connections to a proxy that is not running", calls, connections.Load())
	}
	// Nobody is warned: the Agent login is refused, and a personal login is
	// told nothing.
	if got := warnings.String(); got != "" {
		t.Fatalf("warnings: %q", got)
	}
}

// The engine's state can name an address nothing listens at: an engine that
// was killed left it behind, and its process id went to another program. That
// is no proxy running, as with the hook proxy: a human login hears nothing,
// and an Agent login is told once that nothing is protected.
func TestStalePhaseUpStateIsNoProxyRunning(t *testing.T) {
	withHookRuntimeDirectory(t)
	directory := withTunnelStateDirectory(t)
	noSession(t)
	stale := "http://phase:" + leakTestCapability + "@" + closedAddress(t)
	engineProxyState(t, directory, stale, os.Getpid())
	warnings := captureLeakWarnings(t)
	if found := leakguard.Locate(); len(found) != 1 || found[0].URL != stale || found[0].Source != leakTunnelSource {
		t.Fatalf("the state was not read: %+v", found)
	}
	for i := 0; i < 3; i++ {
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatalf("a human login was refused: %v", err)
		}
	}
	if warnings.Len() != 0 {
		t.Fatalf("a human login was warned about a proxy that is not running: %q", warnings.String())
	}
	for i := 0; i < 2; i++ {
		handOut(t, &phase.AgentBackend{})
	}
	if got := warnings.String(); got != "" {
		t.Fatalf("warnings: %q", got)
	}
}

// Any other failure of the engine's proxy warns a personal login once and
// hands it its values. An Agent login is refused: the engine is what reads
// its model traffic, and the refusal names it in place of the warning.
func TestAFailedRegistrationWithThePhaseUpEngineWarnsOnceAndCarriesOn(t *testing.T) {
	for name, c := range map[string]struct {
		fail    func(*leakControlProxy)
		warning string
		refusal error
	}{
		"an HTTP error":              {func(f *leakControlProxy) { f.keyStatus = http.StatusInternalServerError }, leakTunnelWarning, errLeakTunnelUnreachable},
		"a capability it refuses":    {func(f *leakControlProxy) { f.keyStatus = http.StatusProxyAuthRequired }, leakTunnelWarning, errLeakTunnelUnreachable},
		"an answer that is not JSON": {func(f *leakControlProxy) { f.keyBody = "<html>not the proxy</html>" }, leakTunnelWarning, errLeakTunnelUnreachable},
		"a full inventory":           {func(f *leakControlProxy) { f.full = true }, leakTunnelFullWarning, errLeakTunnelFull},
	} {
		t.Run(name, func(t *testing.T) {
			withHookRuntimeDirectory(t)
			directory := withTunnelStateDirectory(t)
			noSession(t)
			fake, proxyURL := newLeakControlProxy(t)
			c.fail(fake)
			engineProxyState(t, directory, proxyURL, os.Getpid())
			warnings := captureLeakWarnings(t)
			for _, backend := range []phase.SecretsBackend{nil, &phase.AgentBackend{}, nil, &phase.AgentBackend{}} {
				err := protectSecrets(context.Background(), backend, leakTestSecrets)
				if _, agent := backend.(*phase.AgentBackend); agent {
					if !errors.Is(err, c.refusal) || strings.Contains(err.Error(), "sk_live") || strings.Contains(err.Error(), "phase ai") {
						t.Fatalf("an Agent login with the engine failing: %v", err)
					}
				} else if err != nil {
					t.Fatalf("a personal login outside a session was refused: %v", err)
				}
			}
			// The warning points at phase up's own commands: phase ai status
			// shows nothing of this proxy. It is said once, by the personal
			// logins; a refusal says its own line instead.
			if got := warnings.String(); got != c.warning+"\n" || strings.Contains(got, "sk_live") || strings.Contains(got, "phase ai") {
				t.Fatalf("four failed registrations warned %q", got)
			}
			fake.mu.Lock()
			reached := fake.requests
			fake.mu.Unlock()
			if reached == 0 {
				t.Fatal("the proxy was never asked: the test shows nothing")
			}
		})
	}
}

// The engine's proxy is the one that reads what the tools on this machine
// send through the tunnel, so it is told of a value whatever else runs: with
// the proxy the harness hooks keep running, and inside a session with that
// session's proxy too. Before, the first proxy found was the only one told,
// and with the hook proxy running the engine never learnt a value.
func TestThePhaseUpEngineIsRegisteredWithWhateverElseRuns(t *testing.T) {
	hookDirectory := withHookRuntimeDirectory(t)
	directory := withTunnelStateDirectory(t)
	noSession(t)
	up, upURL := newLeakControlProxy(t)
	engineProxyState(t, directory, upURL, os.Getpid())
	hook, hookURL := newLeakControlProxy(t)
	// The hook proxy never reads the harness's own traffic, and says so.
	hook.reads(false, leakguard.ReasonNotInPath)
	hookProxyState(t, hookDirectory, hookURL, os.Getpid())
	warnings := captureLeakWarnings(t)
	registrations := func(fake *leakControlProxy) int {
		posts, _, _ := fake.registered()
		return posts
	}
	said := func() string {
		got := warnings.String()
		warnings.Reset()
		proxyWarning = oncePerSource{}
		return got
	}
	fill := func(fake *leakControlProxy, full bool) {
		fake.mu.Lock()
		fake.full = full
		fake.mu.Unlock()
	}
	agent, human := phase.SecretsBackend(&phase.AgentBackend{}), phase.SecretsBackend(nil)

	// The hook proxy and the engine both run: both are told, in the order of
	// the sources and under the same placeholder.
	found := leakguard.Locate()
	if len(found) != 2 || found[0].Source != leakRuntimeSource || found[1].Source != leakTunnelSource || found[1].URL != upURL || found[1].InSession() {
		t.Fatalf("with the hook proxy and the engine running: %+v", found)
	}
	for _, backend := range []phase.SecretsBackend{human, agent} {
		if err := protectSecrets(context.Background(), backend, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	_, hookIDs, _ := hook.registered()
	_, upIDs, _ := up.registered()
	if want := []string{"secret:STRIPE_KEY", "secret:STRIPE_KEY"}; !reflect.DeepEqual(hookIDs, want) || !reflect.DeepEqual(upIDs, want) {
		t.Fatalf("the hook proxy was told of %v and the engine of %v", hookIDs, upIDs)
	}
	if got := said(); got != "" {
		t.Fatalf("registrations that worked said %q", got)
	}
	// The hook proxy's state is stale. Before, the command stopped at it.
	hookProxyState(t, hookDirectory, "http://phase:"+leakTestCapability+"@"+closedAddress(t), os.Getpid())
	for _, backend := range []phase.SecretsBackend{human, agent} {
		if err := protectSecrets(context.Background(), backend, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	if got := said(); got != "" || registrations(up) != 4 {
		t.Fatalf("with the hook proxy gone: %q, %d registrations with the engine", got, registrations(up))
	}
	hookProxyState(t, hookDirectory, hookURL, os.Getpid())

	// Inside a session all three are told, the session's own first.
	session, sessionURL := newLeakControlProxy(t)
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": sessionURL}
	leakguard.Environment = func(key string) string { return environment[key] }
	if found := leakguard.Locate(); len(found) != 3 || !found[0].InSession() || found[1].Source != leakRuntimeSource || found[2].Source != leakTunnelSource {
		t.Fatalf("inside a session: %+v", found)
	}
	for _, backend := range []phase.SecretsBackend{human, agent} {
		if err := protectSecrets(context.Background(), backend, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	if got := said(); got != "" || registrations(session) != 2 || registrations(hook) != 4 || registrations(up) != 6 {
		t.Fatalf("inside a session: %q, and %d, %d and %d registrations", got, registrations(session), registrations(hook), registrations(up))
	}
	// The engine's proxy fails there: one line that names it and points at
	// phase up's own commands, and no refusal, for an Agent login either.
	fill(up, true)
	for _, backend := range []phase.SecretsBackend{agent, human} {
		if err := protectSecrets(context.Background(), backend, leakTestSecrets); err != nil {
			t.Fatalf("a failure of the engine's proxy refused a command inside a session: %v", err)
		}
	}
	if got := said(); got != leakTunnelProxyFullWarning+"\n" || !strings.Contains(got, "phase up engine") || strings.Contains(got, "phase ai") {
		t.Fatalf("with the engine's inventory full, inside a session: %q", got)
	}
	// Both fail: a line for each, since each reads traffic of its own.
	fill(hook, true)
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); err != nil {
		t.Fatal(err)
	}
	if got := said(); got != leakHookProxyFullWarning+"\n"+leakTunnelProxyFullWarning+"\n" {
		t.Fatalf("with both inventories full, inside a session: %q", got)
	}
	// The session's proxy stops answering: an Agent login is refused before
	// either of the others is spoken to.
	fill(hook, false)
	fill(up, false)
	environment["HTTPS_PROXY"] = "http://phase:" + leakTestCapability + "@" + closedAddress(t)
	toldHook, toldUp := registrations(hook), registrations(up)
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); !errors.Is(err, errLeakProtectionUnreachable) {
		t.Fatalf("an Agent login inside a session carried on without leak protection: %v", err)
	}
	if got := said(); got != "" || registrations(hook) != toldHook || registrations(up) != toldUp {
		t.Fatalf("a refused command said %q and registered with another proxy", got)
	}

	// Outside a session again, the engine's proxy cannot be reached while the
	// hook proxy takes the values: a personal login is warned, naming it. An
	// Agent login is refused, since the engine is what reads its model
	// traffic, and the hook proxy was told all the same.
	leakguard.Environment = func(string) string { return "" }
	broken, brokenURL := newLeakControlProxy(t)
	broken.keyStatus = http.StatusInternalServerError
	engineProxyState(t, directory, brokenURL, os.Getpid())
	if err := protectSecrets(context.Background(), human, leakTestSecrets); err != nil {
		t.Fatalf("a personal login outside a session was refused: %v", err)
	}
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); !errors.Is(err, errLeakTunnelUnreachable) {
		t.Fatalf("an Agent login with the engine unreachable: %v", err)
	}
	if got := said(); got != leakTunnelProxyWarning+"\n" || registrations(hook) != toldHook+2 {
		t.Fatalf("with the engine unreachable and the hook proxy running: %q, %d registrations with the hook proxy", got, registrations(hook)-toldHook)
	}
	// Neither runs: no proxy, as with none found, and nobody is warned.
	hookProxyState(t, hookDirectory, "http://phase:"+leakTestCapability+"@"+closedAddress(t), os.Getpid())
	engineProxyState(t, directory, "http://phase:"+leakTestCapability+"@"+closedAddress(t), os.Getpid())
	for _, backend := range []phase.SecretsBackend{human, agent, agent} {
		handOut(t, backend)
	}
	if got := said(); got != "" {
		t.Fatalf("with neither proxy running: %q", got)
	}
}

// With the hook proxy and the engine both running, a command tells each who it
// is and fetches each one's keys from it: a proxy's keys are its own, and the
// entries it is sent are made under them, never under another's.
func TestEachProxyIsToldWhoTheCommandIsAndHandsItsOwnKeys(t *testing.T) {
	hookDirectory := withHookRuntimeDirectory(t)
	directory := withTunnelStateDirectory(t)
	noSession(t)
	up, upURL := newLeakControlProxy(t)
	up.keyID = "engine-key"
	engineProxyState(t, directory, upURL, os.Getpid())
	hook, hookURL := newLeakControlProxy(t)
	hook.keyID = "hook-key"
	hookProxyState(t, hookDirectory, hookURL, os.Getpid())
	warnings := captureLeakWarnings(t)
	mine := phaseproxy.NewInventoryIdentity("https://console.test", "org-of-the-command", phaseproxy.InventoryLoginUser, "account-1")
	asked := 0
	previous := leakIdentity
	leakIdentity = func(context.Context) phaseproxy.InventoryIdentity { asked++; return mine }
	t.Cleanup(func() { leakIdentity = previous })
	for range 2 {
		if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 2 || warnings.Len() != 0 {
		t.Fatalf("the command asked who it is %d times, and said %q", asked, warnings.String())
	}
	for name, fake := range map[string]*leakControlProxy{"hook proxy": hook, "engine": up} {
		fake.mu.Lock()
		keyCalls, keyAsked, stated, posts := fake.keyCalls, fake.asked, fake.stated, fake.posts
		fake.mu.Unlock()
		// A refused key id would have been a 400: each registration carried
		// the id of the keys this proxy handed out.
		if keyCalls != 1 || posts != 2 || !reflect.DeepEqual(keyAsked, []phaseproxy.InventoryIdentity{mine}) ||
			!reflect.DeepEqual(stated, []phaseproxy.InventoryIdentity{mine, mine}) {
			t.Fatalf("the %s: %d key requests as %+v, %d registrations as %+v", name, keyCalls, keyAsked, posts, stated)
		}
	}
}

// A masked list or get reads values and shows none of them. Leak protection is
// told all the same, so a value someone pastes into the chat is known; and
// since nothing is handed out, nothing can refuse or warn.
func TestMaskedValuesAreLearnedAndNeverRefused(t *testing.T) {
	warnings := captureLeakWarnings(t)
	previousEnvironment := leakguard.Environment
	leakguard.Environment = func(string) string { return "" }
	t.Cleanup(func() { leakguard.Environment = previousEnvironment })

	calls := 0
	var registered []leakguard.Value
	previous := leakRegister
	leakRegister = func(_ context.Context, _ leakguard.Proxy, values []leakguard.Value) (leakguard.Result, error) {
		calls++
		registered = values
		return leakguard.Result{Added: len(values)}, nil
	}
	t.Cleanup(func() { leakRegister = previous })

	// No proxy runs: nothing to tell, and nothing is said.
	learnSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets)
	if calls != 0 {
		t.Fatalf("registered with no proxy running: %d calls", calls)
	}

	// A session whose proxy is the hook's, which reads no model traffic: an
	// Agent's hand-out is refused there, and a masked read still teaches it.
	downSession(t)
	if err := protectSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets); err == nil {
		t.Fatal("the hand-out this test compares against was not refused")
	}
	calls, registered = 0, nil
	template := sdk.SecretResult{Key: "DATABASE_URL", Value: "postgres://${DB_USER}:${DB_PASSWORD}@${DB_HOST}/app", Type: "secret", Path: "/"}
	sealed := sdk.SecretResult{Key: "SIGNING_KEY", Value: "Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3Pd5Sg0Uj", Type: "sealed", Path: "/"}
	learnSecrets(context.Background(), &phase.AgentBackend{}, append(append([]sdk.SecretResult{}, leakTestSecrets...), template, sealed))
	if calls != 1 {
		t.Fatalf("a masked read was registered %d times, want once", calls)
	}
	// The config value and the template stay out: a template's text is what
	// configuration files hold, and is no secret.
	if len(registered) != 2 || registered[0].ID != "STRIPE_KEY" || registered[1].ID != "SIGNING_KEY" || registered[1].Type != "sealed" {
		t.Fatalf("learned: %+v", registered)
	}

	// A proxy that cannot take them changes nothing for the command.
	leakRegister = func(context.Context, leakguard.Proxy, []leakguard.Value) (leakguard.Result, error) {
		return leakguard.Result{}, errors.New("unreachable")
	}
	learnSecrets(context.Background(), &phase.AgentBackend{}, leakTestSecrets)
	if warnings.Len() != 0 {
		t.Fatalf("a masked read warned: %q", warnings.String())
	}
}

// The Canary line of phase ai status: nothing before the canary was replaced
// tells its code, and nothing is said where leak protection replaces nothing.
func TestCanarySummarySaysWhenTheCanaryWasReplacedAndItsCodeOnlyThen(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 15, 0, 0, time.UTC)
	seen := func(ago time.Duration, tool string) *remoteapi.CanaryStatus {
		return &remoteapi.CanaryStatus{Code: "482917", SeenAt: now.Add(-ago), Tool: tool, Host: "api2.cursor.sh"}
	}
	for name, c := range map[string]struct {
		status remoteapi.LeakProtectionStatus
		want   string
	}{
		"not sent yet":      {remoteapi.LeakProtectionStatus{Mode: "censor"}, "not seen since this proxy started"},
		"seconds ago":       {remoteapi.LeakProtectionStatus{Mode: "censor", Canary: seen(12*time.Second, "cursor")}, "replaced for Cursor on api2.cursor.sh, 12 s ago (code 482917)"},
		"minutes ago":       {remoteapi.LeakProtectionStatus{Mode: "censor", Canary: seen(5*time.Minute+30*time.Second, "cursor")}, "replaced for Cursor on api2.cursor.sh, 5 min ago (code 482917)"},
		"hours ago":         {remoteapi.LeakProtectionStatus{Mode: "censor", Canary: seen(3*time.Hour, "")}, "replaced on api2.cursor.sh, 3 h ago (code 482917)"},
		"observe":           {remoteapi.LeakProtectionStatus{Mode: "observe"}, ""},
		"off":               {remoteapi.LeakProtectionStatus{Mode: "off"}, ""},
		"a clock that went": {remoteapi.LeakProtectionStatus{Mode: "censor", Canary: seen(-time.Minute, "cursor")}, "replaced for Cursor on api2.cursor.sh, 0 s ago (code 482917)"},
	} {
		if got := canarySummary(c.status, now); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
