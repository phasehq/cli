package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/phasehq/cli/internal/agentapi/e2etest"
	"github.com/phasehq/cli/internal/devicekey"
	"github.com/phasehq/golang-sdk/v2/phase/crypto"
	"github.com/phasehq/golang-sdk/v2/phase/dpop"
)

// accessListing is the listing of one end-to-end encrypted app whose only
// environment carries the Agent's copies of its key.
func accessListing(wrappedKeyShare string, environment e2etest.Environment, agentPublicKey string) map[string]any {
	listing := map[string]any{
		"schemaVersion": 1,
		"apps": []any{map[string]any{
			"connectionId": "c1", "connectionName": "orders secrets", "grantId": "g1",
			"app": map[string]string{"id": "app-1", "name": "orders"}, "encryption": "E2E",
			"environments": []any{map[string]string{
				"id": "e1", "name": "Development", "envType": "dev", "identityKey": environment.PublicKey,
				"wrappedSalt": e2etest.Seal(environment.Salt, agentPublicKey), "wrappedSeed": e2etest.Seal(environment.Seed, agentPublicKey),
			}},
			"access": map[string]any{"read": map[string]string{"effect": "allow"}}, "grantExpiresAt": nil,
		}},
		"expired": []any{},
	}
	if wrappedKeyShare != "" {
		listing["agentKey"] = map[string]string{"wrappedKeyShare": wrappedKeyShare}
	}
	return listing
}

func listedClient(t *testing.T, token string, listing map[string]any) (*Client, *AppAccessResponse) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(listing)
	}))
	t.Cleanup(server.Close)
	client, err := NewClient(server.URL, token, nil)
	if err != nil {
		t.Fatal(err)
	}
	access, err := client.AppAccess(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return client, access
}

func TestAppAccessKeepsTheKeyShareThatOpensTheEnvironmentKey(t *testing.T) {
	agent, environment := e2etest.NewAgentKey(), e2etest.NewEnvironment()
	client, access := listedClient(t, agent.Token, accessListing(agent.WrappedKeyShare, environment, agent.PublicKey))

	app := access.Apps[0]
	listed := app.Environments[0]
	if app.Encryption != "E2E" || listed.IdentityKey != environment.PublicKey || access.AgentKey != nil {
		t.Fatalf("listing = %+v", access)
	}
	for name, sealed := range map[string][2]string{
		"seed": {listed.WrappedSeed.Reveal(), environment.Seed}, "salt": {listed.WrappedSalt.Reveal(), environment.Salt},
	} {
		if opened, err := client.OpenSealed(sealed[0]); err != nil || opened != sealed[1] {
			t.Fatalf("the %s did not open with the Agent's key: %v", name, err)
		}
	}
	// What the seed gives is the environment's key, which the SDK encrypts to.
	seed, _ := client.OpenSealed(listed.WrappedSeed.Reveal())
	if publicKey, _, err := crypto.GenerateEnvKeyPair(seed); err != nil || publicKey != listed.IdentityKey {
		t.Fatalf("the opened seed does not give the listed public key: %v", err)
	}

	printed := fmt.Sprintf("%v %+v %#v %v %+v %#v", access, access, access, client, client, client)
	for name, sensitive := range map[string]string{
		"Agent private key": agent.PrivateKey, "wrapped key share": agent.WrappedKeyShare, "token share": agent.ShareA,
		"wrap key": agent.WrapKey, "wrapped seed": listed.WrappedSeed.Reveal(), "wrapped salt": listed.WrappedSalt.Reveal(),
	} {
		if strings.Contains(printed, sensitive) {
			t.Fatalf("the %s leaked through formatting", name)
		}
	}
}

func TestOpenSealedNeedsThisAgentsKey(t *testing.T) {
	agent, stranger, environment := e2etest.NewAgentKey(), e2etest.NewAgentKey(), e2etest.NewEnvironment()
	sealed := e2etest.Seal(environment.Seed, agent.PublicKey)
	tests := map[string]struct {
		token, share, sealed string
	}{
		"no key share was listed":                {agent.Token, "", sealed},
		"the share is wrapped for another token": {agent.Token, stranger.WrappedKeyShare, sealed},
		"the share is not hex":                   {agent.Token, "not-hex", sealed},
		"sealed to another Agent":                {agent.Token, agent.WrappedKeyShare, e2etest.Seal(environment.Seed, stranger.PublicKey)},
		"not a sealed value":                     {agent.Token, agent.WrappedKeyShare, environment.Seed},
		"tampered":                               {agent.Token, agent.WrappedKeyShare, sealed[:len(sealed)-6] + "AAAA=="},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			client, _ := listedClient(t, test.token, accessListing(test.share, environment, agent.PublicKey))
			opened, err := client.OpenSealed(test.sealed)
			if err == nil || opened != "" {
				t.Fatal("a value was opened without this Agent's key")
			}
			for _, sensitive := range []string{environment.Seed, agent.PrivateKey, agent.ShareA, agent.WrapKey, test.sealed} {
				if strings.Contains(err.Error(), sensitive) {
					t.Fatalf("the error carries key material: %v", err)
				}
			}
		})
	}
	// Only an Agent token carries its half of the Agent's key.
	user, _ := fetchThroughConsole(t, testToken("pss_user", 1, ""), configPayload(agent.WrappedKeyShare))
	if _, err := user.OpenSealed(sealed); err == nil {
		t.Fatal("a personal token opened a value sealed to an Agent")
	}
}

func TestEncryptedSecretsCallsUseTheEndToEndAPIWithTheAgentToken(t *testing.T) {
	agent, environment := e2etest.NewAgentKey(), e2etest.NewEnvironment()
	console := &e2etest.Console{}
	stored := environment.Secret("s1", "/backend", "API_KEY", "live-value", "secret")
	console.Add("app-1", "Development", stored, environment.Secret("s2", "/", "OTHER", "other-value", "config"))
	server := httptest.NewServer(console)
	defer server.Close()

	// The device proof every Agent call carries is on these calls as well.
	store := devicekey.Store{Directory: t.TempDir()}
	if _, _, err := store.LoadOrCreate(true); err != nil {
		t.Fatal(err)
	}
	devicekey.EnableSigning(store)
	t.Cleanup(devicekey.DisableSigning)

	// A Console served under a path keeps that path before the API's.
	client, err := NewClient(server.URL+"/phase", agent.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	secrets, err := client.ListEncryptedAppSecrets(ctx, "app-1", "Development", "/backend", stored.KeyDigest)
	if err != nil || len(secrets) != 1 || secrets[0].ID != "s1" || secrets[0].Key != stored.Key || secrets[0].Value != stored.Value ||
		secrets[0].Path != "/backend" || secrets[0].Type != "secret" || secrets[0].Lifecycle != "static" {
		t.Fatalf("one secret by path and digest = %+v, %v", secrets, err)
	}
	if secrets, err := client.ListEncryptedAppSecrets(ctx, "app-1", "Development", "", ""); err != nil || len(secrets) != 2 {
		t.Fatalf("every secret = %d, %v", len(secrets), err)
	}
	created := environment.Secret("", "/", "NEW", "new-value", "")
	write := EncryptedAppSecretWrite{Key: created.Key, KeyDigest: created.KeyDigest, Value: created.Value, Path: "/", Tags: []string{}, Type: "sealed"}
	if err := client.CreateEncryptedAppSecrets(ctx, "app-1", "Development", []EncryptedAppSecretWrite{write}); err != nil {
		t.Fatal(err)
	}
	write.ID, write.Path, write.Type, write.Comment = "s1", "/moved", "", stored.Value
	if err := client.UpdateEncryptedAppSecrets(ctx, "app-1", "Development", []EncryptedAppSecretWrite{write}); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteEncryptedAppSecrets(ctx, "app-1", "Development", []string{"s2"}); err != nil {
		t.Fatal(err)
	}

	entry := `"key":"` + created.Key + `","keyDigest":"` + created.KeyDigest + `","value":"` + created.Value + `"`
	want := []struct{ method, path, digest, body string }{
		{"GET", "/backend", stored.KeyDigest, ""},
		{"GET", "", "", ""},
		{"POST", "", "", `{"secrets":[{` + entry + `,"path":"/","tags":[],"comment":"","type":"sealed"}]}`},
		{"PUT", "", "", `{"secrets":[{"id":"s1",` + entry + `,"path":"/moved","tags":[],"comment":"` + stored.Value + `"}]}`},
		{"DELETE", "", "", `{"secrets":["s2"]}`},
	}
	calls := console.TakeCalls()
	if len(calls) != len(want) {
		t.Fatalf("%d calls", len(calls))
	}
	for index, call := range calls {
		expected := want[index]
		if call.Method != expected.method || call.Path != "/phase/service/secrets/" || call.Query.Encode() != "app_id=app-1&env=Development" ||
			call.Header.Get("Path") != expected.path || call.Header.Get("KeyDigest") != expected.digest || call.Body != expected.body ||
			call.Header.Get("Authorization") != "Bearer Agent "+agent.Lookup || call.Header.Get("Environment") != "" ||
			call.Header.Get(dpop.HeaderName) == "" {
			t.Fatalf("call %d = %s %s?%s path=%q digest=%q body=%s", index, call.Method, call.Path, call.Query.Encode(),
				call.Header.Get("Path"), call.Header.Get("KeyDigest"), call.Body)
		}
	}
	if held := console.Secrets("app-1", "Development"); len(held) != 2 || held[0].Path != "/moved" || held[0].Type != "secret" || held[1].Type != "sealed" {
		t.Fatalf("the Console holds %+v", held)
	}
}

func TestEncryptedSecretsRefusalsKeepTheSentenceAndRequest(t *testing.T) {
	agent := e2etest.NewAgentKey()
	console := &e2etest.Console{}
	server := httptest.NewServer(console)
	defer server.Close()
	client, err := NewClient(server.URL, agent.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var refusal *AppSecretsError
	// No grant covers the environment: the Console says how to ask, for each kind of call.
	_, err = client.ListEncryptedAppSecrets(ctx, "app-1", "Production", "", "")
	if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusForbidden || refusal.Code != "agent_grant_missing" ||
		!strings.Contains(string(refusal.Request), `"access":"read"`) {
		t.Fatalf("read without a grant: %v", err)
	}
	err = client.CreateEncryptedAppSecrets(ctx, "app-1", "Production", []EncryptedAppSecretWrite{})
	if !errors.As(err, &refusal) || refusal.Code != "agent_grant_missing" || !strings.Contains(string(refusal.Request), `"access":"read_write"`) {
		t.Fatalf("write without a grant: %v", err)
	}
	console.Refuse = func(*http.Request) (int, string) {
		return http.StatusConflict, `{"error":"This Agent has no copy of the key for the secrets of orders (Production).","code":"agent_environment_key_missing","value":"ph:v1:leaked"}`
	}
	err = client.DeleteEncryptedAppSecrets(ctx, "app-1", "Production", []string{"s1"})
	if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusConflict || refusal.Code != "agent_environment_key_missing" ||
		refusal.Message != "This Agent has no copy of the key for the secrets of orders (Production)." || refusal.Request != nil ||
		strings.Contains(err.Error(), "leaked") {
		t.Fatalf("no key at the Console: %+v", refusal)
	}
}
