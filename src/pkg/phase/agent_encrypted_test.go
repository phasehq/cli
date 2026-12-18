package phase

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/phasehq/cli/internal/agentapi/e2etest"
	"github.com/phasehq/cli/pkg/ai"
	sdk "github.com/phasehq/golang-sdk/v2/phase"
)

// encryptedConsole is a Console for an Agent login: the access listing, the
// end-to-end secrets API keeping ciphertext, and the plaintext secrets API,
// which an older Console serves Agents through, for the environments it was
// given.
type encryptedConsole struct {
	t     *testing.T
	agent e2etest.AgentKey
	vault *e2etest.Console
	// apps is the listing, and share the key share it carries.
	apps  []map[string]any
	share string
	// plain holds what the plaintext API serves, by "<app id>/<environment
	// name in lower case>".
	plain map[string][]map[string]any

	mu         sync.Mutex
	plainCalls []string
}

func newEncryptedConsole(t *testing.T) *encryptedConsole {
	t.Helper()
	agent := e2etest.NewAgentKey()
	return &encryptedConsole{t: t, agent: agent, vault: &e2etest.Console{}, share: agent.WrappedKeyShare, plain: map[string][]map[string]any{}}
}

func (c *encryptedConsole) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/service/public/v1/agents/app-access/":
		listing := map[string]any{"schemaVersion": 1, "apps": c.apps, "expired": []any{}}
		if c.share != "" {
			listing["agentKey"] = map[string]string{"wrappedKeyShare": c.share}
		}
		_ = json.NewEncoder(w).Encode(listing)
	case "/service/secrets/":
		c.vault.ServeHTTP(w, r)
	case "/service/public/v1/secrets/":
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.plainCalls = append(c.plainCalls, strings.TrimSpace(r.Method+" "+r.URL.RawQuery+" "+string(body)))
		c.mu.Unlock()
		query := r.URL.Query()
		secrets, held := c.plain[query.Get("app_id")+"/"+strings.ToLower(query.Get("env"))]
		if !held {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"This Workflow has no access to that environment.","code":"agent_grant_missing"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(secrets)
	default:
		c.t.Errorf("an Agent login called %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (c *encryptedConsole) takePlainCalls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls := c.plainCalls
	c.plainCalls = nil
	return calls
}

// backend is the backend of a new command: it reads the listing afresh.
func (c *encryptedConsole) backend() *AgentBackend {
	c.t.Helper()
	server := httptest.NewServer(http.HandlerFunc(c.serve))
	c.t.Cleanup(server.Close)
	c.t.Setenv("PHASE_SERVICE_TOKEN", c.agent.Token)
	c.t.Setenv("PHASE_HOST", server.URL)
	c.t.Setenv("PHASE_OFFLINE", "")
	c.t.Cleanup(func() { ai.SetAgentLogin(false) })
	backend, err := NewBackend()
	if err != nil {
		c.t.Fatal(err)
	}
	return backend.(*AgentBackend)
}

func listedApp(id, name, encryption string, environments ...map[string]any) map[string]any {
	return listedAppWithAccess(id, name, encryption, "allow", environments...)
}

// listedAppWithAccess lists an app whose grant reads with the given effect and
// may create, update and delete.
func listedAppWithAccess(id, name, encryption, read string, environments ...map[string]any) map[string]any {
	effect := func(value string) map[string]string { return map[string]string{"effect": value} }
	return map[string]any{
		"connectionId": "connection-" + id, "connectionName": name + " secrets", "grantId": "grant-" + id,
		"app": map[string]string{"id": id, "name": name}, "encryption": encryption, "environments": environments,
		"access":         map[string]any{"read": effect(read), "create": effect("allow"), "update": effect("allow"), "delete": effect("allow")},
		"grantExpiresAt": nil,
	}
}

// environment is an environment as the listing gives it: with the Agent's
// copy of its key when it holds one, and of its seed when it may read.
func (c *encryptedConsole) environment(name string, key *e2etest.Environment, readable bool) map[string]any {
	listed := map[string]any{"id": "env-" + strings.ToLower(name), "name": name, "envType": "dev"}
	if key != nil {
		listed["identityKey"] = key.PublicKey
		listed["wrappedSalt"] = e2etest.Seal(key.Salt, c.agent.PublicKey)
		if readable {
			listed["wrappedSeed"] = e2etest.Seal(key.Seed, c.agent.PublicKey)
		}
	}
	return listed
}

func TestAgentReadsAndWritesAnEndToEndEncryptedApp(t *testing.T) {
	console := newEncryptedConsole(t)
	development := e2etest.NewEnvironment()
	console.apps = []map[string]any{listedApp("app-orders", "orders", "E2E", console.environment("Development", &development, true))}
	documented := development.Secret("s-api", "/", "API_KEY", "live-api-value", "secret")
	documented.Comment, documented.Tags = e2etest.Seal("rotate monthly", development.PublicKey), []string{"backend"}
	console.vault.Add("app-orders", "Development", documented,
		development.Secret("s-level", "/", "LOG_LEVEL", "info", "config"),
		development.Secret("s-nested", "/backend", "NESTED", "nested-value", ""))
	backend := console.backend()
	held := func() []e2etest.Secret { return console.vault.Secrets("app-orders", "Development") }

	secrets, err := backend.Get(sdk.GetOptions{AppID: "app-orders", EnvName: "development", Raw: true})
	want := []sdk.SecretResult{
		{Key: "API_KEY", Value: "live-api-value", Comment: "rotate monthly", Path: "/", Tags: []string{"backend"}, Type: "secret", Lifecycle: "static", Application: "orders", Environment: "Development"},
		{Key: "LOG_LEVEL", Value: "info", Path: "/", Tags: []string{}, Type: "config", Lifecycle: "static", Application: "orders", Environment: "Development"},
		{Key: "NESTED", Value: "nested-value", Path: "/backend", Tags: []string{}, Type: "secret", Lifecycle: "static", Application: "orders", Environment: "Development"},
	}
	if err != nil || !reflect.DeepEqual(secrets, want) {
		t.Fatalf("read = %d secrets, %v", len(secrets), err)
	}
	if backend.SecretID(secrets[0]) != "s-api" || backend.SecretID(secrets[2]) != "s-nested" {
		t.Fatal("the secrets' Phase ids were not kept for leak protection")
	}
	if calls := console.vault.TakeCalls(); len(calls) != 1 || calls[0].Method != "GET" || calls[0].Query.Get("env") != "Development" ||
		calls[0].Header.Get("Path") != "" || calls[0].Header.Get("KeyDigest") != "" {
		t.Fatalf("read calls = %+v", calls)
	}

	// One key is asked for by its digest, a path by its name, and tags are matched here.
	one, err := backend.Get(sdk.GetOptions{AppName: "ORDERS", EnvName: "Development", Keys: []string{"LOG_LEVEL"}, Path: "/"})
	if err != nil || len(one) != 1 || one[0].Key != "LOG_LEVEL" || one[0].Value != "info" {
		t.Fatalf("one key = %d secrets, %v", len(one), err)
	}
	if calls := console.vault.TakeCalls(); len(calls) != 1 || calls[0].Header.Get("KeyDigest") != development.Digest("LOG_LEVEL") || calls[0].Header.Get("Path") != "/" {
		t.Fatalf("one key calls = %d", len(calls))
	}
	if tagged, err := backend.Get(sdk.GetOptions{AppID: "app-orders", Tag: "back", Raw: true}); err != nil || len(tagged) != 1 || tagged[0].Key != "API_KEY" {
		t.Fatalf("tagged = %d secrets, %v", len(tagged), err)
	}
	console.vault.TakeCalls()

	err = backend.Create(sdk.CreateOptions{AppID: "app-orders", EnvName: "development", Type: "sealed", KeyValuePairs: []sdk.KeyValuePair{
		{Key: "NEW_TOKEN", Value: "new-token-value"}, {Key: "FLAG", Value: "on", Type: "config"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	created := held()[3:]
	if len(created) != 2 || development.Open(created[0].Key) != "NEW_TOKEN" || development.Open(created[0].Value) != "new-token-value" ||
		created[0].KeyDigest != development.Digest("NEW_TOKEN") || created[0].Path != "/" || created[0].Type != "sealed" ||
		development.Open(created[1].Value) != "on" || created[1].Type != "config" || created[0].Comment != "" || len(created[0].Tags) != 0 {
		t.Fatalf("the Console holds %d new secrets", len(created))
	}
	if calls := console.vault.TakeCalls(); len(calls) != 1 || calls[0].Method != "POST" ||
		strings.Contains(calls[0].Body, "new-token-value") || strings.Contains(calls[0].Body, "NEW_TOKEN") {
		t.Fatalf("a create sent a key or value in the clear (%d calls)", len(calls))
	}

	before := held()[0]
	if err := backend.Update(sdk.UpdateOptions{AppID: "app-orders", Key: "API_KEY", Value: "rotated-value", SourcePath: "/"}); err != nil {
		t.Fatal(err)
	}
	after := held()[0]
	if development.Open(after.Value) != "rotated-value" || development.Open(after.Key) != "API_KEY" || after.KeyDigest != before.KeyDigest ||
		after.Comment != before.Comment || !reflect.DeepEqual(after.Tags, []string{"backend"}) || after.Path != "/" || after.Type != "secret" || after.ID != "s-api" {
		t.Fatalf("after a new value the Console holds %+v", after.Path)
	}
	calls := console.vault.TakeCalls()
	if len(calls) != 2 || calls[0].Method != "GET" || calls[0].Header.Get("KeyDigest") != development.Digest("API_KEY") || calls[0].Header.Get("Path") != "/" ||
		calls[1].Method != "PUT" || strings.Contains(calls[1].Body, "rotated-value") || strings.Contains(calls[1].Body, "API_KEY") {
		t.Fatalf("update calls = %d", len(calls))
	}
	// Moving and retyping a secret leaves its stored value as it is.
	before = held()[1]
	if err := backend.Update(sdk.UpdateOptions{AppID: "app-orders", Key: "LOG_LEVEL", DestinationPath: "/moved", Type: "secret"}); err != nil {
		t.Fatal(err)
	}
	if after := held()[1]; after.Value != before.Value || after.Path != "/moved" || after.Type != "secret" || development.Open(after.Key) != "LOG_LEVEL" {
		t.Fatalf("after a move the Console holds path %q type %q", after.Path, after.Type)
	}
	console.vault.TakeCalls()
	var notFound *sdk.ErrSecretNotFound
	if err := backend.Update(sdk.UpdateOptions{AppID: "app-orders", Key: "MISSING", Value: "x", SourcePath: "/"}); !errors.As(err, &notFound) ||
		notFound.Key != "MISSING" || notFound.Path != "/" {
		t.Fatalf("update of a missing key: %v", err)
	}
	if calls := console.vault.TakeCalls(); len(calls) != 1 || calls[0].Method != "GET" {
		t.Fatalf("update of a missing key wrote (%d calls)", len(calls))
	}

	missing, err := backend.Delete(sdk.DeleteOptions{AppID: "app-orders", KeysToDelete: []string{"NEW_TOKEN", "MISSING"}, Path: "/"})
	if err != nil || !reflect.DeepEqual(missing, []string{"MISSING"}) || len(held()) != 4 {
		t.Fatalf("delete: missing=%v held=%d err=%v", missing, len(held()), err)
	}
	if calls := console.vault.TakeCalls(); len(calls) != 2 || calls[0].Header.Get("Path") != "/" || calls[1].Method != "DELETE" || calls[1].Body != `{"secrets":["`+created[0].ID+`"]}` {
		t.Fatalf("delete calls = %d", len(calls))
	}
	if missing, err := backend.Delete(sdk.DeleteOptions{AppID: "app-orders", KeysToDelete: []string{"NESTED"}}); err != nil || len(missing) != 0 || len(held()) != 3 {
		t.Fatalf("delete from every path: missing=%v held=%d err=%v", missing, len(held()), err)
	}
	if plain := console.takePlainCalls(); len(plain) != 0 {
		t.Fatalf("an end-to-end encrypted app was sent to the plaintext API: %v", plain)
	}
}

// A key the Agent holds that does not check out stops the call before anything is sent.
func TestAgentEnvironmentKeyIsCheckedBeforeItIsUsed(t *testing.T) {
	development, other := e2etest.NewEnvironment(), e2etest.NewEnvironment()
	stranger := e2etest.NewAgentKey()
	tests := map[string]struct {
		prepare func(console *encryptedConsole, listed map[string]any)
		want    string
	}{
		"the listed public key is another environment's": {func(_ *encryptedConsole, listed map[string]any) {
			listed["identityKey"] = other.PublicKey
		}, "does not match the environment's public key"},
		"the seed is another environment's": {func(console *encryptedConsole, listed map[string]any) {
			listed["wrappedSeed"] = e2etest.Seal(other.Seed, console.agent.PublicKey)
		}, "does not match the environment's public key"},
		"the seed is not a seed": {func(console *encryptedConsole, listed map[string]any) {
			listed["wrappedSeed"] = e2etest.Seal("not-a-seed", console.agent.PublicKey)
		}, "does not match the environment's public key"},
		"the seed is sealed to another Agent": {func(_ *encryptedConsole, listed map[string]any) {
			listed["wrappedSeed"] = e2etest.Seal(development.Seed, stranger.PublicKey)
		}, "could not be opened: the value is not sealed to this Agent's key"},
		"the salt is sealed to another Agent": {func(_ *encryptedConsole, listed map[string]any) {
			listed["wrappedSalt"] = e2etest.Seal(development.Salt, stranger.PublicKey)
		}, "could not be opened: the value is not sealed to this Agent's key"},
		"the salt is empty": {func(console *encryptedConsole, listed map[string]any) {
			listed["wrappedSalt"] = e2etest.Seal("", console.agent.PublicKey)
		}, "could not be opened: it is not an environment salt"},
		"the salt is not a salt": {func(console *encryptedConsole, listed map[string]any) {
			listed["wrappedSalt"] = e2etest.Seal("not-a-salt", console.agent.PublicKey)
		}, "could not be opened: it is not an environment salt"},
		"the listing carries no key share": {func(console *encryptedConsole, _ map[string]any) {
			console.share = ""
		}, "could not be opened: the Agent's key could not be rebuilt from this token"},
		"the key share is wrapped for another token": {func(console *encryptedConsole, _ map[string]any) {
			console.share = stranger.WrappedKeyShare
		}, "could not be opened: the Agent's key could not be rebuilt from this token"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			console := newEncryptedConsole(t)
			listed := console.environment("Development", &development, true)
			test.prepare(console, listed)
			console.apps = []map[string]any{listedApp("app-orders", "orders", "E2E", listed)}
			console.vault.Add("app-orders", "Development", development.Secret("s-api", "/", "API_KEY", "live-api-value", "secret"))
			backend := console.backend()

			_, readErr := backend.Get(sdk.GetOptions{AppID: "app-orders"})
			createErr := backend.Create(sdk.CreateOptions{AppID: "app-orders", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "new-value"}}})
			updateErr := backend.Update(sdk.UpdateOptions{AppID: "app-orders", Key: "API_KEY", Value: "rotated-value"})
			_, deleteErr := backend.Delete(sdk.DeleteOptions{AppID: "app-orders", KeysToDelete: []string{"API_KEY"}})
			for call, err := range map[string]error{"read": readErr, "create": createErr, "update": updateErr, "delete": deleteErr} {
				if err == nil || !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), "orders (Development)") {
					t.Fatalf("%s: %v", call, err)
				}
				for _, sensitive := range []string{development.Seed, development.Salt, other.Seed, listed["wrappedSeed"].(string), listed["wrappedSalt"].(string)} {
					if strings.Contains(err.Error(), sensitive) {
						t.Fatalf("%s: the error carries key material", call)
					}
				}
			}
			if calls := console.vault.TakeCalls(); len(calls) != 0 || len(console.vault.Secrets("app-orders", "Development")) != 1 {
				t.Fatalf("%d calls were sent with a key that did not check out", len(calls))
			}
		})
	}
}

// A Workflow that may write but not read is given the salt and the public
// key, not the seed: it creates secrets and reads none.
func TestAgentWithoutTheSeedWritesAndDoesNotRead(t *testing.T) {
	console := newEncryptedConsole(t)
	development := e2etest.NewEnvironment()
	console.apps = []map[string]any{listedApp("app-orders", "orders", "E2E", console.environment("Development", &development, false))}
	console.vault.Add("app-orders", "Development", development.Secret("s-api", "/", "API_KEY", "live-api-value", "secret"))
	backend := console.backend()

	const unreadable = "This Workflow may write the secrets of orders (Development) but not read them, so they cannot be decrypted here."
	secrets, err := backend.Get(sdk.GetOptions{AppID: "app-orders"})
	if err == nil || err.Error() != unreadable || secrets != nil {
		t.Fatalf("read without the seed: %d secrets, %v", len(secrets), err)
	}
	if err := backend.Update(sdk.UpdateOptions{AppID: "app-orders", Key: "API_KEY", Value: "rotated-value"}); err == nil || err.Error() != unreadable {
		t.Fatalf("update without the seed: %v", err)
	}
	if _, err := backend.Delete(sdk.DeleteOptions{AppID: "app-orders", KeysToDelete: []string{"API_KEY"}}); err == nil || err.Error() != unreadable {
		t.Fatalf("delete without the seed: %v", err)
	}
	for _, call := range console.vault.TakeCalls() {
		if call.Method != "GET" {
			t.Fatalf("%s was sent for a secret that could not be found", call.Method)
		}
	}

	if err := backend.Create(sdk.CreateOptions{AppID: "app-orders", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "new-value"}}}); err != nil {
		t.Fatal(err)
	}
	created := console.vault.Secrets("app-orders", "Development")[1]
	if development.Open(created.Key) != "NEW" || development.Open(created.Value) != "new-value" || created.KeyDigest != development.Digest("NEW") {
		t.Fatal("a secret created without the seed is not one the environment's key opens")
	}

	// The Console is asked all the same, so its refusal and request reach the Agent.
	console.vault.Refuse = func(*http.Request) (int, string) {
		return http.StatusForbidden, `{"error":"'orders secrets' needs a member's approval before this Workflow can read secrets in orders (Development).","code":"agent_access_ask","request":{"kind":"access_change","title":"Allow read secrets on orders secrets","action":{"type":"agent_grant.allow","version":1,"connectionId":"connection-app-orders","allow":{"classes":["read"]}}}}`
	}
	_, err = backend.Get(sdk.GetOptions{AppID: "app-orders"})
	var refusal *AgentRefusal
	if !errors.As(err, &refusal) || refusal.Code != "agent_access_ask" || !strings.Contains(string(refusal.Request), `"classes":["read"]`) {
		t.Fatalf("the Console's refusal of a read: %v", err)
	}
}

// Without a key for the environment a call still goes to the Console, which
// decides it and says how to ask. It goes to the end-to-end API with no secret
// in it, whoever decrypts the app.
func TestAgentWithoutAKeyStillAsksTheConsole(t *testing.T) {
	console := newEncryptedConsole(t)
	development := e2etest.NewEnvironment()
	console.apps = []map[string]any{
		listedApp("app-orders", "orders", "E2E", console.environment("Development", &development, true), console.environment("Staging", nil, false)),
		listedApp("app-shop", "shop", "SSE", console.environment("Development", nil, false)),
	}
	console.vault.Add("app-orders", "Staging")
	backend := console.backend()
	value := sdk.KeyValuePair{Key: "NEW", Value: "new-value"}

	const keyless = "This Agent holds no key for the secrets of orders (Staging). A member gives it one when they grant this Workflow access to the app."
	if _, err := backend.Get(sdk.GetOptions{AppID: "app-orders", EnvName: "staging"}); err == nil || err.Error() != keyless {
		t.Fatalf("read without a key: %v", err)
	}
	if err := backend.Create(sdk.CreateOptions{AppID: "app-orders", EnvName: "staging", KeyValuePairs: []sdk.KeyValuePair{value}}); err == nil || err.Error() != keyless {
		t.Fatalf("create without a key: %v", err)
	}
	if calls := console.vault.TakeCalls(); len(calls) != 2 || calls[1].Method != "POST" || calls[1].Body != `{"secrets":[]}` || len(console.vault.Secrets("app-orders", "Staging")) != 0 {
		t.Fatalf("calls without a key = %+v", calls)
	}

	for name, selectors := range map[string]sdk.GetOptions{
		"an app that is not listed":         {AppID: "app-unknown", EnvName: "production"},
		"an environment that is not listed": {AppID: "app-orders", EnvName: "production"},
	} {
		var refusal *AgentRefusal
		_, err := backend.Get(selectors)
		if !errors.As(err, &refusal) || refusal.Code != "agent_grant_missing" || !strings.Contains(string(refusal.Request), `"appId":"`+selectors.AppID+`"`) ||
			!strings.Contains(string(refusal.Request), `"access":"read"`) {
			t.Fatalf("%s, read: %v", name, err)
		}
		err = backend.Create(sdk.CreateOptions{AppID: selectors.AppID, EnvName: selectors.EnvName, KeyValuePairs: []sdk.KeyValuePair{value}})
		if !errors.As(err, &refusal) || refusal.Code != "agent_grant_missing" || !strings.Contains(string(refusal.Request), `"access":"read_write"`) {
			t.Fatalf("%s, create: %v", name, err)
		}
		calls := console.vault.TakeCalls()
		if len(calls) != 2 || calls[1].Body != `{"secrets":[]}` || calls[1].Query.Get("env") != "production" {
			t.Fatalf("%s: calls = %+v", name, calls)
		}
	}
	// So is an environment of a server-side encrypted app, listed or not.
	for _, env := range []string{"development", "production"} {
		var refusal *AgentRefusal
		if _, err := backend.Get(sdk.GetOptions{AppID: "app-shop", EnvName: env}); !errors.As(err, &refusal) || refusal.Code != "agent_grant_missing" {
			t.Fatalf("%s of a server-side encrypted app without a key: %v", env, err)
		}
		if err := backend.Create(sdk.CreateOptions{AppID: "app-shop", EnvName: env, KeyValuePairs: []sdk.KeyValuePair{value}}); err == nil {
			t.Fatalf("%s of a server-side encrypted app without a key: a create passed", env)
		}
		calls := console.vault.TakeCalls()
		if len(calls) != 2 || calls[0].Query.Get("app_id") != "app-shop" || calls[1].Body != `{"secrets":[]}` {
			t.Fatalf("%s of a server-side encrypted app without a key: calls = %+v", env, calls)
		}
	}
	if plain := console.takePlainCalls(); len(plain) != 0 {
		t.Fatalf("a call went to the plaintext API: %v", plain)
	}
}

// A Console that serves end-to-end encrypted apps to Agents is sent nothing in
// the clear, whatever the listing says of an app's encryption.
func TestAgentSendsNoPlaintextToACurrentConsole(t *testing.T) {
	for name, encryption := range map[string]any{
		"SSE": "SSE", "E2E": "E2E", "absent": nil, "empty": "", "lower case": "sse", "trailing space": "SSE ", "unknown": "AES",
	} {
		t.Run(name, func(t *testing.T) {
			console := newEncryptedConsole(t)
			app := listedApp("app-orders", "orders", "", console.environment("Development", nil, false))
			if encryption == nil {
				delete(app, "encryption")
			} else {
				app["encryption"] = encryption
			}
			console.apps = []map[string]any{app}
			// The plaintext API would take the calls if it were sent them.
			console.plain["app-orders/development"] = []map[string]any{
				{"id": "s-api", "key": "API_KEY", "value": "stored-value", "path": "/", "tags": []string{}, "type": "secret"},
			}
			backend := console.backend()

			_, readErr := backend.Get(sdk.GetOptions{AppID: "app-orders"})
			createErr := backend.Create(sdk.CreateOptions{AppID: "app-orders", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "new-value"}}})
			updateErr := backend.Update(sdk.UpdateOptions{AppID: "app-orders", Key: "API_KEY", Value: "rotated-value"})
			if readErr == nil || createErr == nil || updateErr == nil {
				t.Fatalf("a call without a key passed: read %v, create %v, update %v", readErr, createErr, updateErr)
			}
			if plain := console.takePlainCalls(); len(plain) != 0 {
				t.Fatalf("the plaintext API was sent %v", plain)
			}
			sealed := console.vault.TakeCalls()
			if len(sealed) != 3 {
				t.Fatalf("%d calls to the end-to-end API", len(sealed))
			}
			for _, call := range sealed {
				if strings.Contains(call.Body, "new-value") || strings.Contains(call.Body, "rotated-value") {
					t.Fatalf("%s carried a value in the clear", call.Method)
				}
			}
		})
	}
}

func TestEnvironmentKeyIsNotPrinted(t *testing.T) {
	console := newEncryptedConsole(t)
	development := e2etest.NewEnvironment()
	console.apps = []map[string]any{listedApp("app-orders", "orders", "E2E", console.environment("Development", &development, true))}
	backend := console.backend()
	target, err := backend.target("", "Development", "app-orders", "read")
	if err != nil {
		t.Fatal(err)
	}
	key, err := backend.openKey(target)
	if err != nil || key.privateKey != development.PrivateKey || key.salt != development.Salt {
		t.Fatalf("the environment key did not open: %v", err)
	}
	printed := fmt.Sprintf("%v %+v %#v %s %v %+v %#v", key, key, key, key, &key, &key, &key)
	if strings.Contains(printed, development.PrivateKey) || strings.Contains(printed, development.Salt) {
		t.Fatal("an environment key was printed")
	}
}

// A server-side encrypted app is listed with the Agent's copies of its
// environment keys, as an end-to-end encrypted one is, and read and written
// the same way: ciphertext to the end-to-end API, with references resolved
// here, into either kind of app.
func TestAgentUsesAServerSideEncryptedAppEndToEnd(t *testing.T) {
	console := newEncryptedConsole(t)
	orders, shop := e2etest.NewEnvironment(), e2etest.NewEnvironment()
	listedShop := console.environment("Development", &shop, true)
	console.apps = []map[string]any{
		listedApp("app-orders", "orders", "E2E", console.environment("Development", &orders, true)),
		listedApp("app-shop", "shop", "SSE", listedShop),
	}
	console.vault.Add("app-orders", "Development", orders.Secret("o-token", "/", "TOKEN", "orders-token-value", "secret"))
	console.vault.Add("app-shop", "Development",
		shop.Secret("s-token", "/", "TOKEN", "shop-token-value", "secret"),
		shop.Secret("s-dsn", "/", "DSN", "${TOKEN}|${orders::Development.TOKEN}", "config"))
	// The plaintext API would answer if it were asked.
	console.plain["app-shop/development"] = []map[string]any{
		{"id": "s-dsn", "key": "DSN", "value": "resolved-by-the-console", "path": "/", "tags": []string{}, "type": "config"},
	}
	backend := console.backend()
	held := func() map[string]e2etest.Secret {
		byKey := map[string]e2etest.Secret{}
		for _, secret := range console.vault.Secrets("app-shop", "Development") {
			byKey[shop.Open(secret.Key)] = secret
		}
		return byKey
	}

	data, err := UserData(backend)
	if err != nil {
		t.Fatal(err)
	}
	listed := data.Apps[1]
	if key := listed.EnvironmentKeys[0]; listed.Encryption != "SSE" || key.IdentityKey != shop.PublicKey ||
		key.WrappedSeed != listedShop["wrappedSeed"] || key.WrappedSalt != listedShop["wrappedSalt"] || data.WrappedKeyShare != "" {
		t.Fatalf("a server-side encrypted app = %s without its environment key", listed.Encryption)
	}

	secrets, err := backend.Get(sdk.GetOptions{AppID: "app-shop", Keys: []string{"DSN"}})
	if err != nil || len(secrets) != 1 || secrets[0].Value != "shop-token-value|orders-token-value" || secrets[0].Type != "secret" {
		t.Fatalf("read of a server-side encrypted app = %d secrets, %v", len(secrets), err)
	}
	if calls := console.vault.TakeCalls(); len(calls) != 3 || calls[0].Header.Get("KeyDigest") != shop.Digest("DSN") {
		t.Fatalf("read calls = %d", len(calls))
	}

	// The Console cannot follow a reference into an end-to-end encrypted app to
	// check the write, so it is refused here.
	var refusal *AgentRefusal
	err = backend.Create(sdk.CreateOptions{AppID: "app-shop", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "new-${orders::Development.TOKEN}"}}})
	if !errors.As(err, &refusal) || refusal.Code != "agent_reference_not_readable" || !strings.Contains(err.Error(), "The secrets of orders are end-to-end encrypted") ||
		len(console.vault.TakeCalls()) != 0 {
		t.Fatalf("a reference into an end-to-end encrypted app: %v", err)
	}
	if err := backend.Create(sdk.CreateOptions{AppID: "app-shop", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "new-${TOKEN}"}}}); err != nil {
		t.Fatal(err)
	}
	if created := held()["NEW"]; shop.Open(created.Value) != "new-${TOKEN}" || created.KeyDigest != shop.Digest("NEW") || created.Path != "/" {
		t.Fatalf("the Console holds %+v", created.Path)
	}
	if err := backend.Update(sdk.UpdateOptions{AppID: "app-shop", Key: "TOKEN", Value: "rotated-value"}); err != nil {
		t.Fatal(err)
	}
	if updated := held()["TOKEN"]; shop.Open(updated.Value) != "rotated-value" || updated.ID != "s-token" {
		t.Fatalf("after an update the Console holds %s", updated.ID)
	}
	if missing, err := backend.Delete(sdk.DeleteOptions{AppID: "app-shop", KeysToDelete: []string{"NEW"}}); err != nil || len(missing) != 0 || len(held()) != 2 {
		t.Fatalf("delete: missing=%v held=%d err=%v", missing, len(held()), err)
	}
	for _, call := range console.vault.TakeCalls() {
		for _, plain := range []string{"new-${TOKEN}", "rotated-value", `"NEW"`, `"TOKEN"`} {
			if strings.Contains(call.Body, plain) {
				t.Fatalf("%s carried %q in the clear", call.Method, plain)
			}
		}
	}
	if plain := console.takePlainCalls(); len(plain) != 0 {
		t.Fatalf("a server-side encrypted app was sent to the plaintext API: %v", plain)
	}
}

// A Console whose listing carries neither the Agent's key share nor an app's
// encryption predates end-to-end encrypted apps for Agents. Every app is read
// and written through its plaintext API, which resolves references itself,
// and nothing goes to its end-to-end API.
func TestAgentUsesTheServerSideAPIOfAnOlderConsole(t *testing.T) {
	console := newEncryptedConsole(t)
	console.share = ""
	app := listedApp("app-shop", "shop", "", console.environment("Development", nil, false))
	delete(app, "encryption")
	console.apps = []map[string]any{app}
	console.plain["app-shop/development"] = []map[string]any{
		{"id": "s-dsn", "key": "DSN", "value": "${TOKEN}", "path": "/", "tags": []string{}, "type": "config"},
	}
	backend := console.backend()

	// What the Console answers is what is returned: references are its to resolve.
	secrets, err := backend.Get(sdk.GetOptions{AppID: "app-shop"})
	if err != nil || len(secrets) != 1 || secrets[0].Value != "${TOKEN}" || secrets[0].Type != "config" {
		t.Fatalf("read = %d secrets, %v", len(secrets), err)
	}
	if err := backend.Create(sdk.CreateOptions{AppID: "app-shop", KeyValuePairs: []sdk.KeyValuePair{{Key: "NEW", Value: "${production.KEY}"}}}); err != nil {
		t.Fatal(err)
	}
	if err := backend.Update(sdk.UpdateOptions{AppID: "app-shop", Key: "DSN", Value: "rotated-value"}); err != nil {
		t.Fatal(err)
	}
	if missing, err := backend.Delete(sdk.DeleteOptions{AppID: "app-shop", KeysToDelete: []string{"DSN"}}); err != nil || len(missing) != 0 {
		t.Fatalf("delete: missing=%v err=%v", missing, err)
	}
	// An app that is not listed is asked for there too.
	if _, err := backend.Get(sdk.GetOptions{AppID: "app-unknown", EnvName: "production"}); err == nil {
		t.Fatal("an app that is not granted was read")
	}
	want := []string{
		"GET app_id=app-shop&env=Development",
		`POST app_id=app-shop&env=Development {"secrets":[{"key":"NEW","value":"${production.KEY}","path":"/"}]}`,
		"GET app_id=app-shop&env=Development&key=DSN&raw=true",
		`PUT app_id=app-shop&env=Development {"secrets":[{"id":"s-dsn","value":"rotated-value"}]}`,
		"GET app_id=app-shop&env=Development&raw=true",
		`DELETE app_id=app-shop&env=Development {"secrets":["s-dsn"]}`,
		"GET app_id=app-unknown&env=production",
	}
	if plain := console.takePlainCalls(); !reflect.DeepEqual(plain, want) {
		t.Fatalf("plaintext calls = %v", plain)
	}
	if sealed := console.vault.TakeCalls(); len(sealed) != 0 {
		t.Fatalf("an older Console was sent to the end-to-end API %d times", len(sealed))
	}
}
