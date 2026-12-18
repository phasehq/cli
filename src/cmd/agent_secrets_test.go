package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi/e2etest"
	"github.com/phasehq/cli/internal/agentapi/providerrulestest"
	"github.com/phasehq/cli/pkg/ai"
	"github.com/phasehq/cli/pkg/config"
	"github.com/phasehq/cli/pkg/phase"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
	"github.com/phasehq/golang-sdk/v2/phase/crypto"
	"github.com/spf13/cobra"
	gokeyring "github.com/zalando/go-keyring"
)

// agentTestKey is the Agent key behind agentTestToken: the fake Console lists
// its share and seals the Agent's copies of environment keys to it.
var agentTestKey = e2etest.NewAgentKey()

var agentTestLookup = agentTestKey.Lookup

func agentTestToken() string {
	return agentTestKey.Token
}

// Values a secret holds. None of them may appear where an Agent reads a
// refusal, and the secret-typed ones never appear in masked output.
const (
	agentSecretValue = "live-secret-value-0123456789"
	agentSealedValue = "sealed-value-0123456789"
	agentConfigValue = "config-value"
)

type consoleSecret struct {
	ID    string   `json:"id"`
	Key   string   `json:"key"`
	Value string   `json:"value"`
	Path  string   `json:"path"`
	Tags  []string `json:"tags"`
	Type  string   `json:"type"`
}

type consoleCall struct {
	method string
	path   string
	query  url.Values
	header http.Header
	body   string
}

// fakeAgentConsole implements the app access listing and the two secrets APIs
// as the contract describes them for an Agent caller. orders-service is a
// server-side encrypted app: the listing carries the Agent's copies of its
// environment keys, and the end-to-end API serves and takes its secrets as
// ciphertext. The public API serves them in the clear, and is what an older
// Console serves Agents through.
type fakeAgentConsole struct {
	t      *testing.T
	server *httptest.Server
	mu     sync.Mutex
	calls  []consoleCall
	// environments holds the secrets of each granted environment of
	// orders-service, by "<app id>/<environment name in lower case>", as the
	// Console reads them with its own key.
	environments map[string][]consoleSecret
	// keys are the keys of those environments.
	keys   map[string]e2etest.Environment
	nextID int
	// older is a Console that predates end-to-end encrypted apps for Agents:
	// its listing carries no key share, no encryption and no key copies, and
	// its end-to-end API does not take an Agent token.
	older bool
	// fail, when it returns a status, answers a secrets call instead.
	fail func(r *http.Request) (int, string, http.Header)
	// appAccess, when set, replaces the app-access listing.
	appAccess string
	// lookup is the token the Console knows.
	lookup string
	// encrypted holds the end-to-end encrypted environments, as ciphertext.
	encrypted *e2etest.Console
}

func newFakeAgentConsole(t *testing.T) *fakeAgentConsole {
	t.Helper()
	console := &fakeAgentConsole{t: t, environments: map[string][]consoleSecret{
		"app-orders/development": {
			{ID: "s-api", Key: "API_KEY", Value: agentSecretValue, Path: "/", Tags: []string{"backend"}, Type: "secret"},
			{ID: "s-sealed", Key: "SIGNING_KEY", Value: agentSealedValue, Path: "/", Tags: []string{}, Type: "sealed"},
			{ID: "s-config", Key: "CONFIG_KEY", Value: agentConfigValue, Path: "/", Tags: []string{"frontend"}, Type: "config"},
			{ID: "s-ref", Key: "REF_KEY", Value: "${CONFIG_KEY}", Path: "/", Tags: []string{}, Type: "config"},
			{ID: "s-nested", Key: "NESTED_KEY", Value: "nested-value", Path: "/backend", Tags: []string{}, Type: "config"},
		},
		"app-orders/staging": {},
	}, keys: map[string]e2etest.Environment{
		"app-orders/development": e2etest.NewEnvironment(),
		"app-orders/staging":     e2etest.NewEnvironment(),
	}, lookup: agentTestLookup, encrypted: &e2etest.Console{}}
	console.server = httptest.NewServer(http.HandlerFunc(console.serve))
	t.Cleanup(console.server.Close)
	return console
}

func (c *fakeAgentConsole) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, consoleCall{method: r.Method, path: r.URL.Path, query: r.URL.Query(), header: r.Header.Clone(), body: string(body)})
	w.Header().Set("Content-Type", "application/json")
	const endToEndAPI = "/service/secrets/"
	if !strings.HasPrefix(r.URL.Path, "/service/public/") && r.URL.Path != endToEndAPI {
		c.t.Errorf("an Agent login called %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Header.Get("Authorization") != "Bearer Agent "+c.lookup {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"The Agent token is not valid.","code":"invalid_token"}`))
		return
	}
	if r.URL.Path == "/service/public/v1/agents/app-access/" {
		if c.appAccess != "" {
			_, _ = w.Write([]byte(c.appAccess))
			return
		}
		_ = json.NewEncoder(w).Encode(c.listing())
		return
	}
	// Who the token is: asked by a command that found a proxy to register with.
	if r.URL.Path == "/service/public/v1/agents/identity/" {
		_, _ = w.Write([]byte(`{"schemaVersion":1,"principalType":"agent","agent":{"id":"agent-orders","name":"orders Agent"},` +
			`"workflow":{"id":"workflow-orders","name":"orders"},"organization":{"id":"org-orders","name":"an organisation"}}`))
		return
	}
	if r.URL.Path != "/service/public/v1/secrets/" && r.URL.Path != endToEndAPI {
		c.t.Errorf("unexpected Console route %s", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if c.fail != nil {
		if status, response, headers := c.fail(r); status != 0 {
			for name, values := range headers {
				w.Header()[name] = values
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(response))
			return
		}
	}
	query := r.URL.Query()
	if r.URL.Path == endToEndAPI {
		if c.older {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Invalid token"}`))
			return
		}
		name := query.Get("app_id") + "/" + strings.ToLower(query.Get("env"))
		if key, held := c.keys[name]; held {
			c.serveSealed(w, r, name, key, body)
			return
		}
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		c.encrypted.ServeHTTP(w, r)
		return
	}
	if c.encrypted.Has(query.Get("app_id"), query.Get("env")) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"This app does not have server-side encryption enabled, which Agent access needs. A member can enable it in the app's settings.","code":"sse_required"}`))
		return
	}
	for _, refused := range []string{"dynamic", "lease", "lease_ttl", "include_dynamic"} {
		if query.Has(refused) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"Dynamic secrets are not available to Agents yet.","code":"agent_dynamic_unsupported"}`))
			return
		}
	}
	environment := query.Get("app_id") + "/" + strings.ToLower(query.Get("env"))
	secrets, granted := c.environments[environment]
	if !granted {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, `{"error":"This Workflow has no access to %s.","code":"agent_grant_missing","request":{"kind":"setup","title":"Read secrets","action":{"type":"agent_connection.app_access","version":1,"appId":%q,"environments":[%q],"access":"read"}}}`,
			environment, query.Get("app_id"), query.Get("env"))
		return
	}
	var payload struct {
		Secrets json.RawMessage `json:"secrets"`
	}
	if r.Method != http.MethodGet {
		if err := json.Unmarshal(body, &payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		var result []consoleSecret
		for _, secret := range secrets {
			if (query.Get("path") != "" && secret.Path != query.Get("path")) || (query.Get("key") != "" && secret.Key != query.Get("key")) {
				continue
			}
			if query.Get("raw") != "true" && strings.HasPrefix(secret.Value, "${") {
				secret.Value = "resolved-reference"
			}
			result = append(result, secret)
		}
		if result == nil {
			result = []consoleSecret{}
		}
		_ = json.NewEncoder(w).Encode(result)
	case http.MethodPost:
		var writes []struct {
			Key, Value, Path, Type string
		}
		_ = json.Unmarshal(payload.Secrets, &writes)
		for _, write := range writes {
			c.nextID++
			kind := write.Type
			if kind == "" {
				kind = "secret"
			}
			secrets = append(secrets, consoleSecret{ID: fmt.Sprintf("s-new-%d", c.nextID), Key: strings.ToUpper(write.Key), Value: write.Value, Path: write.Path, Tags: []string{}, Type: kind})
		}
		c.environments[environment] = secrets
		_, _ = w.Write([]byte(`[]`))
	case http.MethodPut:
		var writes []map[string]string
		_ = json.Unmarshal(payload.Secrets, &writes)
		for _, write := range writes {
			for index := range secrets {
				if secrets[index].ID != write["id"] {
					continue
				}
				if value, present := write["value"]; present {
					secrets[index].Value = value
				}
				if path, present := write["path"]; present {
					secrets[index].Path = path
				}
				if kind, present := write["type"]; present {
					secrets[index].Type = kind
				}
			}
		}
		_, _ = w.Write([]byte(`[]`))
	case http.MethodDelete:
		var ids []string
		_ = json.Unmarshal(payload.Secrets, &ids)
		kept := secrets[:0]
		for _, secret := range secrets {
			if !slices.Contains(ids, secret.ID) {
				kept = append(kept, secret)
			}
		}
		c.environments[environment] = kept
		w.WriteHeader(http.StatusOK)
	}
}

// listing is the app access listing of the orders-service grant.
func (c *fakeAgentConsole) listing() map[string]any {
	allow := map[string]string{"effect": "allow"}
	app := map[string]any{
		"connectionId": "connection-orders", "connectionName": "orders-service secrets", "grantId": "grant-orders",
		"app":            map[string]string{"id": "app-orders", "name": "orders-service"},
		"access":         map[string]any{"read": allow, "create": allow, "update": allow, "delete": allow},
		"grantExpiresAt": nil,
	}
	environments := []map[string]any{
		{"id": "env-dev", "name": "Development", "envType": "dev"},
		{"id": "env-staging", "name": "Staging", "envType": "staging"},
	}
	listing := map[string]any{"schemaVersion": 1, "apps": []any{app}, "expired": []any{}}
	if !c.older {
		app["encryption"] = "SSE"
		listing["agentKey"] = map[string]string{"wrappedKeyShare": agentTestKey.WrappedKeyShare}
		for _, environment := range environments {
			key := c.keys["app-orders/"+strings.ToLower(environment["name"].(string))]
			environment["identityKey"] = key.PublicKey
			environment["wrappedSalt"] = e2etest.Seal(key.Salt, agentTestKey.PublicKey)
			environment["wrappedSeed"] = e2etest.Seal(key.Seed, agentTestKey.PublicKey)
		}
	}
	app["environments"] = environments
	return listing
}

// serveSealed is the end-to-end API for an environment whose key the Console
// holds: what it serves it encrypts, and what it is sent it decrypts.
func (c *fakeAgentConsole) serveSealed(w http.ResponseWriter, r *http.Request, name string, key e2etest.Environment, body []byte) {
	secrets := c.environments[name]
	if r.Method == http.MethodGet {
		answer := []map[string]any{}
		for _, secret := range secrets {
			if (r.Header.Get("Path") != "" && secret.Path != r.Header.Get("Path")) ||
				(r.Header.Get("KeyDigest") != "" && key.Digest(secret.Key) != r.Header.Get("KeyDigest")) {
				continue
			}
			tags := secret.Tags
			if tags == nil {
				tags = []string{}
			}
			answer = append(answer, map[string]any{
				"id": secret.ID, "key": e2etest.Seal(secret.Key, key.PublicKey), "key_digest": key.Digest(secret.Key),
				"value": e2etest.Seal(secret.Value, key.PublicKey), "comment": "", "path": secret.Path, "tags": tags,
				"type": secret.Type, "lifecycle": "static",
			})
		}
		_ = json.NewEncoder(w).Encode(answer)
		return
	}
	var payload struct {
		Secrets json.RawMessage `json:"secrets"`
	}
	if json.Unmarshal(body, &payload) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodDelete {
		var ids []string
		_ = json.Unmarshal(payload.Secrets, &ids)
		c.environments[name] = slices.DeleteFunc(secrets, func(secret consoleSecret) bool { return slices.Contains(ids, secret.ID) })
		return
	}
	var writes []struct {
		ID        string   `json:"id"`
		Key       string   `json:"key"`
		KeyDigest string   `json:"keyDigest"`
		Value     string   `json:"value"`
		Path      string   `json:"path"`
		Tags      []string `json:"tags"`
		Type      string   `json:"type"`
	}
	if json.Unmarshal(payload.Secrets, &writes) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	for _, write := range writes {
		secretKey, keyErr := crypto.DecryptAsymmetric(write.Key, key.PrivateKey, key.PublicKey)
		value, valueErr := crypto.DecryptAsymmetric(write.Value, key.PrivateKey, key.PublicKey)
		if keyErr != nil || valueErr != nil || write.KeyDigest != key.Digest(secretKey) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"Invalid ciphertext format"}`))
			return
		}
		if r.Method == http.MethodPost {
			c.nextID++
			kind := write.Type
			if kind == "" {
				kind = "secret"
			}
			secrets = append(secrets, consoleSecret{ID: fmt.Sprintf("s-new-%d", c.nextID), Key: secretKey, Value: value, Path: write.Path, Tags: write.Tags, Type: kind})
			continue
		}
		for index := range secrets {
			if secrets[index].ID != write.ID {
				continue
			}
			secrets[index].Key, secrets[index].Value, secrets[index].Path, secrets[index].Tags = secretKey, value, write.Path, write.Tags
			if write.Type != "" {
				secrets[index].Type = write.Type
			}
		}
	}
	c.environments[name] = secrets
}

// digest is what the end-to-end API is asked for one key of an environment by.
func (c *fakeAgentConsole) digest(name, key string) string {
	return c.keys[name].Digest(key)
}

func (c *fakeAgentConsole) takeCalls() []consoleCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls := c.calls
	c.calls = nil
	return calls
}

func secretsCalls(calls []consoleCall) []consoleCall {
	return callsTo(calls, "/service/public/v1/secrets/")
}

// encryptedCalls are the calls to the end-to-end secrets API.
func encryptedCalls(calls []consoleCall) []consoleCall {
	return callsTo(calls, "/service/secrets/")
}

// endToEndOnly returns the calls to the end-to-end secrets API, and fails the
// test if any call went to the plaintext one.
func endToEndOnly(t *testing.T, calls []consoleCall) []consoleCall {
	t.Helper()
	if plain := secretsCalls(calls); len(plain) != 0 {
		t.Fatalf("an Agent login used the plaintext secrets API: %+v", plain)
	}
	return encryptedCalls(calls)
}

func callsTo(calls []consoleCall, path string) []consoleCall {
	var result []consoleCall
	for _, call := range calls {
		if call.path == path {
			result = append(result, call)
		}
	}
	return result
}

// isolateAgentCommand gives a command test a throwaway home, config, Phase
// secrets directory and working directory, no harness, no Phase AI session
// and no offline mode. The Agent login comes from PHASE_SERVICE_TOKEN unless
// the test stores one in a mocked keyring.
func isolateAgentCommand(t *testing.T, host string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, name := range []string{"CLAUDECODE", "CURSOR_AGENT", "CODEX", "OPENCODE", "AGENT", "PHASE_AI_ENABLED", "PHASE_OFFLINE"} {
		t.Setenv(name, "")
	}
	t.Setenv("PHASE_CONFIG_PARENT_DIR_SEARCH_DEPTH", "0")
	t.Setenv("PHASE_HOST", host)
	t.Setenv("PHASE_SERVICE_TOKEN", agentTestToken())
	t.Setenv("SHELL", "/bin/sh")
	originalConfig, originalSecretsDir := config.ConfigFilePath, config.PhaseSecretsDir
	config.PhaseSecretsDir = filepath.Join(home, ".phase", "secrets")
	config.ConfigFilePath = filepath.Join(config.PhaseSecretsDir, "config.json")
	t.Cleanup(func() {
		config.ConfigFilePath, config.PhaseSecretsDir = originalConfig, originalSecretsDir
		ai.SetAgentLogin(false)
	})
	ai.SetAgentLogin(false)
	work := t.TempDir()
	t.Chdir(work)
	return work
}

// readModelTraffic gives the test a phase up engine whose proxy takes
// registrations, so an Agent login is handed values: outside a session the
// engine is what reads the model traffic, and without a reader an Agent is
// refused (errLeakModelTrafficUnread).
func readModelTraffic(t *testing.T) {
	t.Helper()
	directory := withTunnelStateDirectory(t)
	_, proxyURL := newLeakControlProxy(t)
	engineProxyState(t, directory, proxyURL, os.Getpid())
}

// runPhaseCommand runs the CLI in process with stdin from the given text and
// returns what it wrote to stdout and stderr. Flags are reset afterwards so
// one run never leaks into the next.
func runPhaseCommand(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	directory := t.TempDir()
	stdout, _ := os.Create(filepath.Join(directory, "stdout"))
	stderr, _ := os.Create(filepath.Join(directory, "stderr"))
	input := filepath.Join(directory, "stdin")
	if err := os.WriteFile(input, []byte(stdin), 0o600); err != nil {
		t.Fatal(err)
	}
	stdinFile, err := os.Open(input)
	if err != nil {
		t.Fatal(err)
	}
	originalOut, originalErr, originalIn := os.Stdout, os.Stderr, os.Stdin
	os.Stdout, os.Stderr, os.Stdin = stdout, stderr, stdinFile
	rootCmd.SetArgs(args)
	executeErr := rootCmd.Execute()
	os.Stdout, os.Stderr, os.Stdin = originalOut, originalErr, originalIn
	rootCmd.SetArgs(nil)
	resetCommandFlags(rootCmd)
	_ = stdout.Close()
	_ = stderr.Close()
	_ = stdinFile.Close()
	out, _ := os.ReadFile(stdout.Name())
	errOut, _ := os.ReadFile(stderr.Name())
	return string(out), string(errOut), executeErr
}

func resetCommandFlags(command *cobra.Command) {
	command.Flags().VisitAll(resetFlag)
	for _, child := range command.Commands() {
		resetCommandFlags(child)
	}
}

// resetFlag restores one flag to its default. Its type is inferred from
// VisitAll, so the test needs no direct import of the flag package.
func resetFlag[F any](flag F) {
	value := reflect.ValueOf(flag).Elem()
	setter := value.FieldByName("Value").Interface().(interface{ Set(string) error })
	_ = setter.Set(value.FieldByName("DefValue").String())
	value.FieldByName("Changed").SetBool(false)
}

func TestAgentSecretsListGetAndExport(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	readModelTraffic(t)

	stdout, stderr, err := runPhaseCommand(t, "", "secrets", "list", "--app-id", "app-orders", "--env", "development", "--show")
	if err != nil {
		t.Fatalf("list: %v (stderr=%s)", err, stderr)
	}
	for _, want := range []string{"API_KEY", "SIGNING_KEY", "CONFIG_KEY", "NESTED_KEY", agentConfigValue, "${CONFIG_KEY}", "[REDACTED]", "orders-service", "Development"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("list output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, agentSecretValue) || strings.Contains(stdout, agentSealedValue) {
		t.Fatalf("list showed a secret value to an Agent:\n%s", stdout)
	}
	if !strings.Contains(stderr, "for Agents on purpose") {
		t.Fatalf("list did not say values are masked: %q", stderr)
	}
	calls := console.takeCalls()
	list := endToEndOnly(t, calls)
	// The masked values are told to leak protection, which is told whose they
	// are: a token from the environment has the Console say so.
	if len(calls) != 3 || calls[0].path != "/service/public/v1/agents/app-access/" || calls[2].path != "/service/public/v1/agents/identity/" || len(list) != 1 ||
		list[0].method != "GET" || list[0].header.Get("Path") != "" || list[0].header.Get("KeyDigest") != "" ||
		list[0].query.Get("app_id") != "app-orders" || list[0].query.Get("env") != "Development" {
		t.Fatalf("list calls = %+v", calls)
	}

	stdout, _, err = runPhaseCommand(t, "", "secrets", "get", "REF_KEY", "--app-id", "app-orders")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil || got["key"] != "REF_KEY" || got["value"] != "${CONFIG_KEY}" {
		t.Fatalf("get = %s (%v)", stdout, err)
	}
	get := endToEndOnly(t, console.takeCalls())
	if len(get) != 1 || get[0].header.Get("KeyDigest") != console.digest("app-orders/development", "REF_KEY") || get[0].header.Get("Path") != "/" {
		t.Fatalf("get calls = %+v", get)
	}
	stdout, _, err = runPhaseCommand(t, "", "secrets", "get", "api_key", "config_key", "--app-id", "app-orders")
	if err != nil || !strings.Contains(stdout, `"[REDACTED]"`) || !strings.Contains(stdout, agentConfigValue) || strings.Contains(stdout, agentSecretValue) {
		t.Fatalf("get several = %s (%v)", stdout, err)
	}
	if get := endToEndOnly(t, console.takeCalls()); len(get) != 1 || get[0].header.Get("KeyDigest") != "" {
		t.Fatalf("a multi-key get narrowed by key: %+v", get)
	}
	_, _, err = runPhaseCommand(t, "", "secrets", "get", "NESTED_KEY", "--app-id", "app-orders")
	if err == nil || !strings.Contains(err.Error(), "No matching secrets found at path /") {
		t.Fatalf("get outside the path: %v", err)
	}
	console.takeCalls()

	stdout, _, err = runPhaseCommand(t, "", "secrets", "export", "--app-id", "app-orders", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var exported map[string]string
	if err := json.Unmarshal([]byte(stdout), &exported); err != nil {
		t.Fatalf("export json = %s (%v)", stdout, err)
	}
	// An export is for a file or a pipe: real values, whatever the type, with
	// references resolved on this machine.
	if exported["CONFIG_KEY"] != agentConfigValue || exported["REF_KEY"] != agentConfigValue ||
		exported["API_KEY"] != agentSecretValue || exported["SIGNING_KEY"] != agentSealedValue || len(exported) != 4 {
		t.Fatalf("export = %v", exported)
	}
	exportCalls := endToEndOnly(t, console.takeCalls())
	if len(exportCalls) != 1 || exportCalls[0].header.Get("Path") != "/" || exportCalls[0].header.Get("KeyDigest") != "" ||
		exportCalls[0].query.Has("dynamic") || exportCalls[0].query.Has("lease") {
		t.Fatalf("export calls = %+v", exportCalls)
	}
	for format, want := range map[string]string{
		"dotenv": "CONFIG_KEY='" + agentConfigValue + "'",
		"yaml":   "CONFIG_KEY: " + agentConfigValue,
		"kv":     "CONFIG_KEY=" + agentConfigValue,
	} {
		stdout, _, err = runPhaseCommand(t, "", "secrets", "export", "CONFIG_KEY", "--app-id", "app-orders", "--format", format)
		if err != nil || !strings.Contains(stdout, want) {
			t.Fatalf("export %s = %q (%v)", format, stdout, err)
		}
	}
	console.takeCalls()

	// Tags filter as they do for other logins: on the client, by substring.
	stdout, _, err = runPhaseCommand(t, "", "secrets", "list", "--app-id", "app-orders", "--tags", "back")
	if err != nil || !strings.Contains(stdout, "API_KEY") || strings.Contains(stdout, "CONFIG_KEY") {
		t.Fatalf("list --tags = %s (%v)", stdout, err)
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 1 || calls[0].query.Has("tags") {
		t.Fatalf("tags were sent to the Console: %+v", calls)
	}
	stdout, _, err = runPhaseCommand(t, "", "secrets", "list", "--app-id", "app-orders", "--path", "/backend")
	if err != nil || !strings.Contains(stdout, "NESTED_KEY") || strings.Contains(stdout, "API_KEY") {
		t.Fatalf("list --path = %s (%v)", stdout, err)
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 1 || calls[0].header.Get("Path") != "/backend" {
		t.Fatalf("list --path calls = %+v", calls)
	}
	// The app may also be chosen by name and the environment by name, exactly
	// but in any case.
	stdout, _, err = runPhaseCommand(t, "", "secrets", "list", "--app", "Orders-Service", "--env", "staging")
	if err != nil || !strings.Contains(stdout, "Staging") {
		t.Fatalf("list by name = %s (%v)", stdout, err)
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 1 || calls[0].query.Get("env") != "Staging" || calls[0].query.Get("app_id") != "app-orders" {
		t.Fatalf("list by name calls = %+v", calls)
	}
}

// An Agent login exports real values in every format: secret, sealed and a
// config value holding a reference, resolved here, with one secrets call and
// nothing extra on stderr. get and list stay masked.
func TestAgentExportWritesRealValuesAndGetListStayMasked(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	readModelTraffic(t)
	console.environments["app-orders/development"] = []consoleSecret{
		{ID: "s-1", Key: "API_KEY", Value: agentSecretValue, Path: "/", Type: "secret"},
		{ID: "s-2", Key: "SIGNING_KEY", Value: agentSealedValue, Path: "/", Type: "sealed"},
		{ID: "s-3", Key: "DSN", Value: "${API_KEY}", Path: "/", Type: "config"},
		{ID: "s-4", Key: "PLAIN", Value: agentConfigValue, Path: "/", Type: "config"},
	}
	for _, format := range []string{"dotenv", "json"} {
		console.takeCalls()
		stdout, stderr, err := runPhaseCommand(t, "", "secrets", "export", "--app-id", "app-orders", "--format", format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if stderr != "" || strings.Contains(stdout, "[REDACTED]") {
			t.Fatalf("%s: stdout=%q stderr=%q", format, stdout, stderr)
		}
		for _, want := range []string{agentSecretValue, agentSealedValue, agentConfigValue} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("%s export lacks %q:\n%s", format, want, stdout)
			}
		}
		if strings.Contains(stdout, "${API_KEY}") || strings.Count(stdout, agentSecretValue) != 2 {
			t.Fatalf("%s export lacks the resolved reference value:\n%s", format, stdout)
		}
		if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 1 {
			t.Fatalf("%s: %d secrets calls", format, len(calls))
		}
	}
	for _, args := range [][]string{
		{"secrets", "list", "--app-id", "app-orders", "--show"},
		{"secrets", "get", "API_KEY", "SIGNING_KEY", "PLAIN", "--app-id", "app-orders"},
	} {
		stdout, _, err := runPhaseCommand(t, "", args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if strings.Contains(stdout, agentSecretValue) || strings.Contains(stdout, agentSealedValue) ||
			!strings.Contains(stdout, "[REDACTED]") || !strings.Contains(stdout, agentConfigValue) {
			t.Fatalf("%v printed:\n%s", args, stdout)
		}
	}
}

func TestAgentSecretsWrites(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	const development = "app-orders/development"
	stored := func(name, key string) consoleSecret {
		console.mu.Lock()
		defer console.mu.Unlock()
		for _, secret := range console.environments[name] {
			if secret.Key == key {
				return secret
			}
		}
		return consoleSecret{}
	}

	stdout, stderr, err := runPhaseCommand(t, "", "secrets", "create", "new_token", "--app-id", "app-orders", "--random", "hex", "--length", "16", "--type", "sealed")
	if err != nil {
		t.Fatalf("create: %v %s", err, stderr)
	}
	calls := endToEndOnly(t, console.takeCalls())
	created := stored(development, "NEW_TOKEN")
	if len(calls) != 2 || calls[0].method != "POST" || calls[1].method != "GET" ||
		len(created.Value) != 16 || created.Path != "/" || created.Type != "sealed" {
		t.Fatalf("create: %d calls, the Console holds %q at %q", len(calls), created.Type, created.Path)
	}
	if strings.Contains(calls[0].body, "NEW_TOKEN") || strings.Contains(calls[0].body, created.Value) {
		t.Fatal("a create sent its key or value in the clear")
	}
	if !strings.Contains(stdout, "NEW_TOKEN") || strings.Contains(stdout, created.Value) {
		t.Fatalf("create output = %s", stdout)
	}

	if _, _, err := runPhaseCommand(t, "info", "secrets", "create", "LOG_LEVEL", "--app-id", "app-orders", "--type", "config", "--path", "/backend"); err != nil {
		t.Fatal(err)
	}
	calls = endToEndOnly(t, console.takeCalls())
	if logLevel := stored(development, "LOG_LEVEL"); len(calls) != 2 || logLevel.Value != "info" || logLevel.Path != "/backend" || logLevel.Type != "config" ||
		calls[1].header.Get("Path") != "/backend" {
		t.Fatalf("create from stdin calls = %+v", calls)
	}

	// Update finds the secret by its key's digest, then writes it back whole.
	stdout, _, err = runPhaseCommand(t, "debug", "secrets", "update", "config_key", "--app-id", "app-orders")
	if err != nil || !strings.Contains(stdout, "Successfully updated the secret") {
		t.Fatalf("update = %s (%v)", stdout, err)
	}
	calls = endToEndOnly(t, console.takeCalls())
	if updated := stored(development, "CONFIG_KEY"); len(calls) != 3 || calls[0].method != "GET" ||
		calls[0].header.Get("KeyDigest") != console.digest(development, "CONFIG_KEY") || calls[0].header.Get("Path") != "/" ||
		calls[1].method != "PUT" || !strings.Contains(calls[1].body, `"id":"s-config"`) || strings.Contains(calls[1].body, "debug") ||
		updated.Value != "debug" || updated.Path != "/" || updated.Type != "config" || !reflect.DeepEqual(updated.Tags, []string{"frontend"}) {
		t.Fatalf("update calls = %+v", calls)
	}
	if _, _, err := runPhaseCommand(t, "", "secrets", "update", "CONFIG_KEY", "--app-id", "app-orders", "--updated-path", "/moved", "--type", "secret"); err != nil {
		t.Fatal(err)
	}
	calls = endToEndOnly(t, console.takeCalls())
	if moved := stored(development, "CONFIG_KEY"); len(calls) != 3 || calls[1].method != "PUT" || moved.Value != "debug" || moved.Path != "/moved" ||
		moved.Type != "secret" || calls[2].header.Get("Path") != "/moved" {
		t.Fatalf("update path and type calls = %+v", calls)
	}
	// A key that is not there gets the message other logins get.
	stdout, _, err = runPhaseCommand(t, "x", "secrets", "update", "MISSING", "--app-id", "app-orders")
	if err != nil || strings.TrimSpace(stdout) != "secret 'MISSING' not found in path '/'" {
		t.Fatalf("update of a missing key = %q (%v)", stdout, err)
	}
	if calls = endToEndOnly(t, console.takeCalls()); len(calls) != 1 || calls[0].method != "GET" {
		t.Fatalf("update of a missing key wrote: %+v", calls)
	}

	stdout, stderr, err = runPhaseCommand(t, "", "secrets", "delete", "api_key", "missing_key", "--app-id", "app-orders")
	if err != nil || !strings.Contains(stderr, "The following keys were not found: MISSING_KEY") {
		t.Fatalf("delete = %s / %s (%v)", stdout, stderr, err)
	}
	calls = endToEndOnly(t, console.takeCalls())
	if len(calls) != 3 || calls[0].method != "GET" || calls[0].header.Get("Path") != "/" || calls[1].method != "DELETE" ||
		calls[1].body != `{"secrets":["s-api"]}` || stored(development, "API_KEY").ID != "" {
		t.Fatalf("delete calls = %+v", calls)
	}
	stdout, _, err = runPhaseCommand(t, "", "secrets", "delete", "NESTED_KEY", "--app-id", "app-orders", "--path", "")
	if err != nil || !strings.Contains(stdout, "Successfully deleted the secrets") {
		t.Fatalf("delete from all paths = %s (%v)", stdout, err)
	}
	if calls = endToEndOnly(t, console.takeCalls()); len(calls) != 3 || calls[0].header.Get("Path") != "" || calls[1].body != `{"secrets":["s-nested"]}` {
		t.Fatalf("delete from all paths calls = %+v", calls)
	}

	envFile := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(envFile, []byte("FIRST=one\nSECOND=two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, _, err = runPhaseCommand(t, "", "secrets", "import", envFile, "--app-id", "app-orders", "--env", "staging", "--type", "config")
	if err != nil || !strings.Contains(stdout, "Successfully imported and encrypted 2 secrets") {
		t.Fatalf("import = %s (%v)", stdout, err)
	}
	calls = endToEndOnly(t, console.takeCalls())
	first, second := stored("app-orders/staging", "FIRST"), stored("app-orders/staging", "SECOND")
	if len(calls) != 1 || calls[0].method != "POST" || calls[0].query.Get("env") != "Staging" || strings.Contains(calls[0].body, "FIRST") ||
		first.Value != "one" || second.Value != "two" || first.Type != "config" || second.Type != "config" || first.Path != "/" {
		t.Fatalf("import calls = %+v", calls)
	}
}

// Against a Console that predates end-to-end encrypted apps for Agents, the
// commands read and write through its server-side API, which resolves
// references itself.
func TestAgentCommandsUseTheServerSideAPIOfAnOlderConsole(t *testing.T) {
	console := newFakeAgentConsole(t)
	console.older = true
	isolateAgentCommand(t, console.server.URL)
	readModelTraffic(t)

	stdout, stderr, err := runPhaseCommand(t, "", "secrets", "list", "--app-id", "app-orders", "--show")
	if err != nil || !strings.Contains(stdout, "${CONFIG_KEY}") || strings.Contains(stdout, agentSecretValue) {
		t.Fatalf("list = %s (%v, stderr=%s)", stdout, err, stderr)
	}
	stdout, _, err = runPhaseCommand(t, "", "secrets", "export", "--app-id", "app-orders", "--format", "json")
	var exported map[string]string
	if err != nil || json.Unmarshal([]byte(stdout), &exported) != nil || exported["API_KEY"] != agentSecretValue || exported["REF_KEY"] != "resolved-reference" {
		t.Fatalf("export = %s (%v)", stdout, err)
	}
	calls := console.takeCalls()
	plain := secretsCalls(calls)
	if len(encryptedCalls(calls)) != 0 || len(plain) != 2 || plain[0].query.Get("raw") != "true" || plain[1].query.Has("raw") || plain[1].query.Get("path") != "/" {
		t.Fatalf("read calls = %+v", calls)
	}

	if _, stderr, err := runPhaseCommand(t, "info", "secrets", "create", "LOG_LEVEL", "--app-id", "app-orders", "--type", "config"); err != nil {
		t.Fatalf("create: %v %s", err, stderr)
	}
	if _, _, err := runPhaseCommand(t, "debug", "secrets", "update", "config_key", "--app-id", "app-orders"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runPhaseCommand(t, "", "secrets", "delete", "api_key", "--app-id", "app-orders"); err != nil {
		t.Fatal(err)
	}
	calls = console.takeCalls()
	var writes []string
	for _, call := range secretsCalls(calls) {
		if call.method != http.MethodGet {
			writes = append(writes, call.method+" "+call.body)
		}
	}
	want := []string{
		`POST {"secrets":[{"key":"LOG_LEVEL","value":"info","path":"/","type":"config"}]}`,
		`PUT {"secrets":[{"id":"s-config","value":"debug"}]}`,
		`DELETE {"secrets":["s-api"]}`,
	}
	if len(encryptedCalls(calls)) != 0 || !reflect.DeepEqual(writes, want) {
		t.Fatalf("writes = %v", writes)
	}
}

func TestAgentSecretsPrintConsoleRefusals(t *testing.T) {
	tests := []struct {
		name, response string
		status         int
		headers        http.Header
		want           []string
		wantRequest    bool
	}{
		{name: "invalid token", status: 401, response: `{"error":"The Agent token is not valid.","code":"invalid_token"}`, want: []string{"The Agent token is not valid."}},
		{name: "grant missing", status: 403, wantRequest: true,
			response: `{"error":"This Workflow has no access to orders-service in Development.","code":"agent_grant_missing","request":{"kind":"setup","title":"Read secrets in orders-service (Development)","action":{"type":"agent_connection.app_access","version":1,"appId":"app-orders","environments":["Development"],"access":"read"}}}`,
			want:     []string{"This Workflow has no access to orders-service in Development.", `"type":"agent_connection.app_access"`}},
		{name: "grant expired", status: 403, wantRequest: true,
			response: `{"error":"Access to orders-service secrets ended.","code":"agent_grant_expired","request":{"kind":"access_change","title":"Renew access to orders-service secrets","action":{"type":"agent_grant.renew","version":1,"connectionId":"connection-orders"}}}`,
			want:     []string{"Access to orders-service secrets ended.", `"type":"agent_grant.renew"`}},
		{name: "access ask", status: 403, wantRequest: true,
			response: `{"error":"Writing secrets needs a member's approval.","code":"agent_access_ask","request":{"kind":"access_change","title":"Create, update and delete secrets","action":{"type":"agent_grant.allow","version":1,"connectionId":"connection-orders","allow":{"classes":["create","update","delete"]}}}}`,
			want:     []string{"Writing secrets needs a member's approval.", `"classes":["create","update","delete"]`}},
		{name: "access blocked", status: 403,
			response: `{"error":"Reading secrets is blocked by the rules of orders-service secrets.","code":"agent_access_blocked","connectionName":"orders-service secrets","class":"read"}`,
			want:     []string{"Reading secrets is blocked by the rules of orders-service secrets.", "A blocked call cannot be requested; tell the human if the task needs it."}},
		{name: "dynamic unsupported", status: 403, response: `{"error":"Dynamic secrets are not available to Agents yet.","code":"agent_dynamic_unsupported"}`,
			want: []string{"Dynamic secrets are not available to Agents yet."}},
		{name: "server-side encryption required", status: 409,
			response: `{"error":"This app does not have server-side encryption enabled, which Agent access needs. A member can enable it in the app's settings.","code":"sse_required"}`,
			want:     []string{"server-side encryption enabled, which Agent access needs"}},
		{name: "environment not found", status: 404, response: `{"error":"Environment 'Development' not found in App app-orders","code":"environment_not_found"}`,
			want: []string{"Environment 'Development' not found in App app-orders"}},
		{name: "rate limited", status: 429, headers: http.Header{"Retry-After": {"7"}}, response: `{"detail":"Request was throttled."}`,
			want: []string{"Request was throttled. Retry after 7 seconds."}},
	}
	for _, test := range tests {
		for _, session := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s in session %t", test.name, session), func(t *testing.T) {
				console := newFakeAgentConsole(t)
				isolateAgentCommand(t, console.server.URL)
				if session {
					t.Setenv("PHASE_AI_ENABLED", "1")
				}
				console.fail = func(*http.Request) (int, string, http.Header) {
					return test.status, `{"value":"` + agentSecretValue + `",` + strings.TrimPrefix(test.response, "{"), test.headers
				}
				stdout, _, err := runPhaseCommand(t, "", "secrets", "list", "--app-id", "app-orders")
				if err == nil {
					t.Fatalf("refusal passed: %s", stdout)
				}
				message := err.Error()
				for _, want := range test.want {
					if !strings.Contains(message, want) {
						t.Fatalf("refusal lacks %q:\n%s", want, message)
					}
				}
				if strings.Contains(message, agentSecretValue) || strings.Contains(stdout, agentSecretValue) {
					t.Fatalf("a refusal carried a secret value:\n%s", message)
				}
				sendLine := "send this JSON unchanged to POST http://phase.invalid/v1/requests"
				switch {
				case !test.wantRequest:
					if strings.Contains(message, "phase.invalid") {
						t.Fatalf("a refusal without a request said how to send one:\n%s", message)
					}
				case session:
					if !strings.Contains(message, "To ask a member for it, "+sendLine) || strings.Contains(message, "filed from inside") {
						t.Fatalf("in-session refusal:\n%s", message)
					}
				default:
					if !strings.Contains(message, "filed from inside a Phase AI session") || !strings.Contains(message, sendLine) {
						t.Fatalf("out-of-session refusal:\n%s", message)
					}
				}
				if test.wantRequest {
					lines := strings.Split(message, "\n")
					var request map[string]any
					if err := json.Unmarshal([]byte(lines[len(lines)-1]), &request); err != nil || request["kind"] == nil {
						t.Fatalf("the request is not the last line as JSON:\n%s", message)
					}
				}
			})
		}
	}
}

// An app or environment the Workflow cannot use is still asked for, so the
// Agent sees the Console's refusal and its ready-to-send request. Only an app
// named by a name nothing matches cannot be sent; that refusal names the app.
func TestAgentSecretsOutsideTheGrantedApps(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)

	// An app that is not listed is asked for on the end-to-end API, as every
	// app is, and a write for it carries no secret.
	_, _, err := runPhaseCommand(t, "", "secrets", "list", "--app-id", "app-unknown", "--env", "production")
	if err == nil || !strings.Contains(err.Error(), `"appId":"app-unknown"`) {
		t.Fatalf("unknown app ID: %v", err)
	}
	calls := console.takeCalls()
	if sealed := encryptedCalls(calls); len(secretsCalls(calls)) != 0 || len(sealed) != 1 || sealed[0].query.Get("app_id") != "app-unknown" || sealed[0].query.Get("env") != "production" {
		t.Fatalf("unknown app ID calls = %+v", calls)
	}
	_, _, err = runPhaseCommand(t, "", "secrets", "create", "X", "--app-id", "app-unknown", "--env", "production", "--random", "hex")
	if err == nil || !strings.Contains(err.Error(), `"appId":"app-unknown"`) || !strings.Contains(err.Error(), `"access":"read_write"`) {
		t.Fatalf("create in an unknown app ID: %v", err)
	}
	calls = console.takeCalls()
	if sealed := encryptedCalls(calls); len(secretsCalls(calls)) != 0 || len(sealed) != 1 || sealed[0].method != "POST" || sealed[0].body != `{"secrets":[]}` {
		t.Fatalf("create in an unknown app ID calls = %+v", calls)
	}
	_, _, err = runPhaseCommand(t, "", "secrets", "get", "API_KEY", "--app-id", "app-orders", "--env", "production")
	if err == nil || !strings.Contains(err.Error(), `"environments":["production"]`) {
		t.Fatalf("ungranted environment: %v", err)
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 1 {
		t.Fatalf("ungranted environment calls = %+v", calls)
	}
	_, _, err = runPhaseCommand(t, "", "secrets", "create", "X", "--app", "billing", "--env", "production", "--random", "hex")
	if err == nil || !strings.Contains(err.Error(), `No app named "billing"`) || !strings.Contains(err.Error(), `apps it can use: "orders-service"`) || !strings.Contains(err.Error(), "must be the app's exact name") ||
		strings.Contains(err.Error(), "contains") ||
		!strings.Contains(err.Error(), `"appName":"billing"`) || !strings.Contains(err.Error(), `"access":"read_write"`) {
		t.Fatalf("unknown app name: %v", err)
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 0 {
		t.Fatalf("an unknown app name reached the secrets API: %+v", calls)
	}
}

func TestAgentAppsListAndInit(t *testing.T) {
	console := newFakeAgentConsole(t)
	work := isolateAgentCommand(t, console.server.URL)

	stdout, _, err := runPhaseCommand(t, "", "apps", "list")
	if err != nil {
		t.Fatal(err)
	}
	var apps []appListEntry
	if err := json.Unmarshal([]byte(stdout), &apps); err != nil || len(apps) != 1 || apps[0].ID != "app-orders" ||
		apps[0].Name != "orders-service" || len(apps[0].Environments) != 2 || apps[0].Environments[0] != (envListEntry{ID: "env-dev", Name: "Development", EnvType: "DEV"}) {
		t.Fatalf("apps list = %s (%v)", stdout, err)
	}
	stdout, _, err = runPhaseCommand(t, "", "init", "--app-id", "app-orders", "--env", "staging")
	if err != nil || !strings.Contains(stdout, "Initialization completed successfully") {
		t.Fatalf("init = %s (%v)", stdout, err)
	}
	written, err := os.ReadFile(filepath.Join(work, ".phase.json"))
	var phaseJSON config.PhaseJSONConfig
	if err != nil || json.Unmarshal(written, &phaseJSON) != nil || phaseJSON.AppID != "app-orders" || phaseJSON.DefaultEnv != "Staging" ||
		phaseJSON.EnvID != "env-staging" || phaseJSON.PhaseApp != "orders-service" {
		t.Fatalf(".phase.json = %s (%v)", written, err)
	}
	console.takeCalls()
	// The commands now pick the app and environment up from .phase.json.
	if _, _, err := runPhaseCommand(t, "", "secrets", "list"); err != nil {
		t.Fatal(err)
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 1 || calls[0].query.Get("app_id") != "app-orders" || calls[0].query.Get("env") != "Staging" {
		t.Fatalf("list from .phase.json calls = %+v", calls)
	}
}

func TestAgentRefusesWhatItCannotUse(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"secrets", "create", "KEY", "--override", "--app-id", "app-orders"}, "Personal overrides are not available to an Agent login."},
		{[]string{"secrets", "update", "KEY", "--override", "--app-id", "app-orders"}, "Personal overrides are not available to an Agent login."},
		{[]string{"secrets", "update", "KEY", "--toggle-override", "--app-id", "app-orders"}, "Personal overrides are not available to an Agent login."},
		{[]string{"shell", "--app-id", "app-orders"}, "phase shell is not available to an Agent login. Use phase run <command> instead."},
		{[]string{"dynamic-secrets", "list", "--app-id", "app-orders"}, "Dynamic secrets are not available to Agents yet."},
		{[]string{"dynamic-secrets", "lease", "generate", "secret-id"}, "Dynamic secrets are not available to Agents yet."},
		{[]string{"secrets", "list", "--app-id", "app-orders", "--lease-ttl", "60"}, "Dynamic secrets are not available to Agents yet."},
		{[]string{"secrets", "list", "--app-id", "app-orders", "--generate-leases", "true"}, "Dynamic secrets are not available to Agents yet."},
		{[]string{"secrets", "get", "API_KEY", "--app-id", "app-orders", "--generate-leases", "true"}, "Dynamic secrets are not available to Agents yet."},
		{[]string{"secrets", "export", "--app-id", "app-orders", "--lease-ttl", "60"}, "Dynamic secrets are not available to Agents yet."},
		{[]string{"run", "--app-id", "app-orders", "--generate-leases", "true", "--", "true"}, "Dynamic secrets are not available to Agents yet."},
		{[]string{"run", "--app-id", "app-orders", "--lease-ttl", "60", "--", "true"}, "Dynamic secrets are not available to Agents yet."},
	}
	for _, test := range tests {
		_, _, err := runPhaseCommand(t, "", test.args...)
		if err == nil || err.Error() != test.want {
			t.Fatalf("phase %s: %v, want %q", strings.Join(test.args, " "), err, test.want)
		}
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 0 {
		t.Fatalf("a refused command reached the secrets API: %+v", calls)
	}
	// Asking for no leases is what the Agent guide says to do, so it is not refused.
	for _, args := range [][]string{
		{"secrets", "list", "--app-id", "app-orders", "--generate-leases", "false"},
		{"secrets", "get", "API_KEY", "--app-id", "app-orders", "--generate-leases=false"},
	} {
		if _, _, err := runPhaseCommand(t, "", args...); err != nil {
			t.Fatalf("phase %s: %v", strings.Join(args, " "), err)
		}
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) == 0 {
		t.Fatal("--generate-leases=false should reach the secrets API")
	}

	t.Setenv("PHASE_OFFLINE", "1")
	for _, args := range [][]string{{"secrets", "list", "--app-id", "app-orders"}, {"run", "--app-id", "app-orders", "--", "true"}, {"apps", "list"}} {
		_, _, err := runPhaseCommand(t, "", args...)
		if err == nil || !strings.HasPrefix(err.Error(), "Offline mode is not available to an Agent login") {
			t.Fatalf("phase %s offline: %v", strings.Join(args, " "), err)
		}
	}
	if calls := console.takeCalls(); len(calls) != 0 {
		t.Fatalf("offline mode reached the Console: %+v", calls)
	}
}

// Masking does not depend on a harness being detected: an Agent login is the
// AI tool by definition.
func TestAgentOutputIsMaskedWithAndWithoutAHarness(t *testing.T) {
	for _, harness := range []string{"", "CLAUDECODE"} {
		t.Run("harness "+harness, func(t *testing.T) {
			console := newFakeAgentConsole(t)
			isolateAgentCommand(t, console.server.URL)
			if harness != "" {
				t.Setenv(harness, "1")
			}
			for _, args := range [][]string{
				{"secrets", "list", "--app-id", "app-orders", "--show"},
				{"secrets", "get", "API_KEY", "SIGNING_KEY", "CONFIG_KEY", "--app-id", "app-orders"},
			} {
				stdout, stderr, err := runPhaseCommand(t, "", args...)
				if err != nil {
					t.Fatalf("%v: %v", args, err)
				}
				if strings.Contains(stdout+stderr, agentSecretValue) || strings.Contains(stdout+stderr, agentSealedValue) ||
					!strings.Contains(stdout, "[REDACTED]") || !strings.Contains(stdout, agentConfigValue) {
					t.Fatalf("%v output:\n%s", args, stdout)
				}
			}
			// The run blocklist applies as well.
			_, _, err := runPhaseCommand(t, "", "run", "--app-id", "app-orders", "--", "printenv")
			if err == nil || !strings.Contains(err.Error(), "is blocked in AI mode") {
				t.Fatalf("printenv under an Agent login: %v", err)
			}
		})
	}
}

func TestAgentRunInjectsAndKeepsSessionVariables(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the child command is written for a POSIX shell")
	}
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	readModelTraffic(t)
	console.environments["app-orders/development"] = append(console.environments["app-orders/development"],
		consoleSecret{ID: "s-aws", Key: "AWS_SECRET_ACCESS_KEY", Value: "live-aws-from-app", Path: "/", Type: "secret"},
		consoleSecret{ID: "s-proxy", Key: "HTTPS_PROXY", Value: "http://app-secret-proxy.invalid:1", Path: "/", Type: "config"},
		consoleSecret{ID: "s-ai", Key: "PHASE_AI_PROXY_URL", Value: "http://app-secret-control.invalid", Path: "/", Type: "config"},
	)
	command := `printf '%s|%s|%s|%s' "$CONFIG_KEY" "$REF_KEY" "$AWS_SECRET_ACCESS_KEY" "$HTTPS_PROXY$PHASE_AI_PROXY_URL"`

	t.Setenv("AWS_SECRET_ACCESS_KEY", "decoy-from-the-session")
	stdout, stderr, err := runPhaseCommand(t, "", "run", "--app-id", "app-orders", "--", command)
	if err != nil {
		t.Fatalf("run outside a session: %v %s", err, stderr)
	}
	parts := strings.Split(stdout, "|")
	if len(parts) != 4 || parts[0] != agentConfigValue || parts[1] != agentConfigValue || parts[2] != "live-aws-from-app" ||
		!strings.Contains(parts[3], "app-secret-proxy") || strings.Contains(stderr, "did not inject") {
		t.Fatalf("outside a session: stdout=%q stderr=%q", stdout, stderr)
	}
	runCalls := endToEndOnly(t, console.takeCalls())
	if len(runCalls) != 1 || runCalls[0].header.Get("Path") != "/" || runCalls[0].header.Get("KeyDigest") != "" || runCalls[0].query.Has("dynamic") {
		t.Fatalf("run calls = %+v", runCalls)
	}

	t.Setenv("PHASE_AI_ENABLED", "1")
	t.Setenv(phaseproxy.ReservedEnvironmentKey, strings.Join(providerrulestest.CredentialEnvironment("aws"), ","))
	stdout, stderr, err = runPhaseCommand(t, "", "run", "--app-id", "app-orders", "--", command)
	if err != nil {
		t.Fatalf("run inside a session: %v %s", err, stderr)
	}
	parts = strings.Split(stdout, "|")
	if len(parts) != 4 || parts[0] != agentConfigValue || parts[2] != "decoy-from-the-session" ||
		strings.Contains(parts[3], "app-secret") {
		t.Fatalf("inside a session: stdout=%q", stdout)
	}
	if !strings.Contains(stderr, "Phase: did not inject AWS_SECRET_ACCESS_KEY, HTTPS_PROXY, PHASE_AI_PROXY_URL: the Phase AI session reserves these names") ||
		!strings.Contains(stderr, "Injected") {
		t.Fatalf("inside a session stderr = %q", stderr)
	}
	if strings.Contains(stderr, "live-aws-from-app") {
		t.Fatalf("the skipped line carried a value: %q", stderr)
	}
}

func TestSkipReservedSessionVariablesOnlyInsideASession(t *testing.T) {
	secrets := func() map[string]string {
		return map[string]string{"HTTPS_PROXY": "x", "https_proxy": "x", "GITHUB_TOKEN": "x", "PHASE_AGENT_TOKEN": "x", "SSL_CERT_FILE": "x", "APP_SETTING": "x"}
	}
	t.Setenv("PHASE_AI_ENABLED", "")
	outside := secrets()
	if skipped := skipReservedSessionVariables(outside); skipped != nil || len(outside) != 6 {
		t.Fatalf("outside a session skipped %v", skipped)
	}
	t.Setenv("PHASE_AI_ENABLED", "1")
	// As a session with an AWS and a GitHub Connection exports it.
	t.Setenv(phaseproxy.ReservedEnvironmentKey, strings.Join(providerrulestest.CredentialEnvironment("aws", "github"), ","))
	inside := secrets()
	skipped := skipReservedSessionVariables(inside)
	want := []string{"GITHUB_TOKEN", "HTTPS_PROXY", "PHASE_AGENT_TOKEN", "SSL_CERT_FILE", "https_proxy"}
	sort.Strings(want)
	if strings.Join(skipped, ",") != strings.Join(want, ",") || len(inside) != 1 || inside["APP_SETTING"] != "x" {
		t.Fatalf("inside a session skipped %v, kept %v", skipped, inside)
	}
}

// A stored Agent login works the same as one in PHASE_SERVICE_TOKEN and leaves
// nothing behind: no offline cache, no user data file.
func TestAgentLoginFromTheKeyringWritesNothingToDisk(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	readModelTraffic(t)
	t.Setenv("PHASE_SERVICE_TOKEN", "")
	t.Setenv("PHASE_HOST", "")
	gokeyring.MockInit()
	const accountID = "agent-0123456789abcdef01234567"
	if err := config.AddUser(config.UserConfig{Host: console.server.URL, ID: accountID, PrincipalType: config.PrincipalAgent, PrincipalName: "Deploy bot"}); err != nil {
		t.Fatal(err)
	}
	if err := gokeyring.Set("phase-cli-user-"+accountID, "pss", agentTestToken()); err != nil {
		t.Fatal(err)
	}
	before := listFiles(t, filepath.Dir(config.PhaseSecretsDir))
	for _, args := range [][]string{
		{"secrets", "list", "--app-id", "app-orders"},
		{"secrets", "get", "API_KEY", "--app-id", "app-orders"},
		{"secrets", "export", "--app-id", "app-orders"},
		{"run", "--app-id", "app-orders", "--", "true"},
		{"apps", "list"},
	} {
		if _, stderr, err := runPhaseCommand(t, "", args...); err != nil {
			t.Fatalf("%v: %v %s", args, err, stderr)
		}
	}
	if len(endToEndOnly(t, console.takeCalls())) != 4 {
		t.Fatal("the stored Agent login did not reach the secrets API")
	}
	if after := listFiles(t, filepath.Dir(config.PhaseSecretsDir)); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Fatalf("an Agent login wrote to disk:\nbefore %v\nafter  %v", before, after)
	}
}

func listFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil {
			files = append(files, path)
		}
		return nil
	})
	sort.Strings(files)
	return files
}

// Personal and service tokens keep the SDK path: the same routes, the same
// Authorization, nothing from the Agent API.
func TestPersonalAndServiceTokensKeepTheSDKPath(t *testing.T) {
	for _, test := range []struct{ token, authorization string }{
		{"pss_user:v1:" + strings.Repeat("e", 64) + ":" + strings.Repeat("b", 64) + ":" + strings.Repeat("c", 64) + ":" + strings.Repeat("d", 64), "Bearer User " + strings.Repeat("e", 64)},
		{"pss_service:v2:" + strings.Repeat("e", 64) + ":" + strings.Repeat("b", 64) + ":" + strings.Repeat("c", 64) + ":" + strings.Repeat("d", 64), "Bearer ServiceAccount " + strings.Repeat("e", 64)},
	} {
		var mu sync.Mutex
		var routes []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			routes = append(routes, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
			mu.Unlock()
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"stop here"}`))
		}))
		isolateAgentCommand(t, server.URL)
		t.Setenv("PHASE_SERVICE_TOKEN", test.token)
		for _, args := range [][]string{
			{"secrets", "list", "--app-id", "app-orders"},
			{"secrets", "export", "--app-id", "app-orders"},
			{"run", "--app-id", "app-orders", "--", "true"},
			{"apps", "list"},
			{"init", "--app-id", "app-orders", "--env", "dev"},
		} {
			if _, _, err := runPhaseCommand(t, "", args...); err == nil {
				t.Fatalf("%v succeeded against a refusing Console", args)
			}
		}
		server.Close()
		if ai.AgentLogin() {
			t.Fatal("a personal or service token was treated as an Agent login")
		}
		if len(routes) != 5 {
			t.Fatalf("routes = %v", routes)
		}
		for _, route := range routes {
			if route != "GET /service/secrets/tokens/ "+test.authorization {
				t.Fatalf("route = %q", route)
			}
		}
	}
}

func TestAIStatusListsAppConnections(t *testing.T) {
	directory := withHookRuntimeDirectory(t)
	withAICAKeystore(t, gokeyring.ErrNotFound)
	originalAIConfig, originalConfig := config.AIConfigPath, config.ConfigFilePath
	config.AIConfigPath = filepath.Join(t.TempDir(), "ai.json")
	config.ConfigFilePath = filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(func() { config.AIConfigPath, config.ConfigFilePath = originalAIConfig, originalConfig })
	if err := config.SaveAIConfig(&config.AIConfig{Enabled: true, HarnessIDs: []string{"claude-code"}}); err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != "http://phase.invalid/v1/status" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"schemaVersion":1,"kind":"phase.ai.status","safeToPrint":true,"connections":[` +
			`{"connectionId":"aws-1","name":"aws-prod","serviceType":"aws","protocol":"http","credentialId":"c","credentialProvider":"aws","state":"ready"},` +
			`{"connectionId":"c-orders","name":"orders-service secrets","serviceType":"phase_app","credentialId":"","credentialProvider":"","protocol":"","state":"active",` +
			`"app":{"id":"app-orders","name":"orders-service"},"environments":[{"id":"e1","name":"Development","envType":"dev"},{"id":"e2","name":"Staging","envType":"staging"}],` +
			`"access":{"read":{"effect":"allow"},"create":{"effect":"allow","until":"2026-11-17T12:00:00Z"},"update":{"effect":"ask"},"delete":{"effect":"block"}}},` +
			`{"connectionId":"c-billing","name":"billing secrets","serviceType":"phase_app","credentialId":"","credentialProvider":"","protocol":"","state":"expired","stateReason":"access_expired",` +
			`"app":{"id":"app-billing","name":"billing"},"environments":[{"id":"e3","name":"Production","envType":"prod"}],"access":{}}]}`))
	}))
	t.Cleanup(proxy.Close)
	parsed, _ := url.Parse(proxy.URL)
	parsed.User = url.UserPassword("phase", "runtime-capability")
	state := hookRuntimeState{
		Version: hookRuntimeStateVersion, Generation: "generation-one", RuntimeFingerprint: "binding-one",
		PID: os.Getpid(), StartedAt: time.Now().UTC(), ProxyURL: parsed.String(),
	}
	if err := writeOwnerOnlyJSON(filepath.Join(directory, hookRuntimeStateFile), state); err != nil {
		t.Fatal(err)
	}
	if err := writeRuntimeEnvironment(directory, os.Getpid(), "generation-one", state.StartedAt, testRuntimeEnvironmentPlan(), nil, true); err != nil {
		t.Fatal(err)
	}
	status := renderAIStatus(context.Background())
	for _, required := range []string{
		"Connections: aws-prod (aws): ready\n",
		"             orders-service secrets (phase_app): active; orders-service (Development, Staging): read, create until 2026-11-17 12:00Z allowed; update ask; delete blocked\n",
		"             billing secrets (phase_app): expired; billing (Production)\n",
	} {
		if !strings.Contains(status, required) {
			t.Fatalf("status missing %q:\n%s", required, status)
		}
	}
}

const expiredBillingAccess = `{"schemaVersion":1,"agentKey":{"wrappedKeyShare":"share"},"apps":[],"expired":[{"connectionId":"connection-billing","connectionName":"billing secrets",` +
	`"app":{"id":"app-billing","name":"billing"},"expiredAt":"2026-11-01T00:00:00Z"}]}`

// A name that matches only an expired grant is sent by app ID, so the Agent
// gets the Console's refusal and its renew request.
func TestAgentAppNameResolvesAnExpiredGrant(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	console.appAccess = expiredBillingAccess
	console.fail = func(r *http.Request) (int, string, http.Header) {
		return http.StatusForbidden, `{"error":"Access to billing secrets ended.","code":"agent_grant_expired","request":{"kind":"access_change","title":"Renew access to billing secrets","action":{"type":"agent_grant.renew","version":1,"connectionId":"connection-billing"}}}`, nil
	}
	_, _, err := runPhaseCommand(t, "", "secrets", "list", "--app", "billing", "--env", "production")
	if err == nil || !strings.Contains(err.Error(), "Access to billing secrets ended.") || !strings.Contains(err.Error(), `"type":"agent_grant.renew"`) {
		t.Fatalf("expired app by name: %v", err)
	}
	if calls := encryptedCalls(console.takeCalls()); len(calls) != 1 || calls[0].query.Get("app_id") != "app-billing" {
		t.Fatalf("expired app by name calls = %+v", calls)
	}
}

func TestAgentAppsListExplainsExpiredAndMissingAccess(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	console.appAccess = expiredBillingAccess
	_, stderr, err := runPhaseCommand(t, "", "apps", "list")
	if err != nil || !strings.Contains(stderr, "Access to billing (app-billing) through billing secrets expired at 2026-11-01T00:00:00Z.") ||
		!strings.Contains(stderr, `{"action":{"connectionId":"connection-billing","type":"agent_grant.renew","version":1},"kind":"access_change","title":"Renew access to billing secrets"}`) {
		t.Fatalf("apps list with expired access: err=%v stderr=%q", err, stderr)
	}

	console = newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	console.appAccess = `{"schemaVersion":1,"apps":[],"expired":[]}`
	_, _, err = runPhaseCommand(t, "", "apps", "list")
	if err == nil || err.Error() != phase.NoAppAccessMessage || !strings.Contains(err.Error(), "phase ai guide app-secrets") {
		t.Fatalf("apps list without access: %v", err)
	}
}

// Inside a session that did not export its reserved names, phase run would
// inject everything; it refuses instead.
func TestRunRefusesASessionWithoutReservedNames(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	t.Setenv("PHASE_AI_ENABLED", "1")
	t.Setenv(phaseproxy.ReservedEnvironmentKey, "")
	if err := os.Unsetenv(phaseproxy.ReservedEnvironmentKey); err != nil {
		t.Fatal(err)
	}
	_, _, err := runPhaseCommand(t, "", "run", "--app-id", "app-orders", "--", "true")
	if err == nil || !strings.Contains(err.Error(), "did not provide its reserved names") {
		t.Fatalf("run without reserved names: %v", err)
	}
	if calls := endToEndOnly(t, console.takeCalls()); len(calls) != 0 {
		t.Fatalf("run fetched secrets it could not filter: %+v", calls)
	}
	// Present but empty is a session with no provider credentials: it runs,
	// with the engine of phase up reading the model traffic.
	readModelTraffic(t)
	t.Setenv(phaseproxy.ReservedEnvironmentKey, "")
	if _, stderr, err := runPhaseCommand(t, "", "run", "--app-id", "app-orders", "--", "true"); err != nil {
		t.Fatalf("run with an empty reserved list: %v %s", err, stderr)
	}
}
