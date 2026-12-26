package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/phasehq/cli/internal/agentapi/e2etest"
	"github.com/phasehq/cli/internal/remoteapi"
	"github.com/phasehq/cli/pkg/config"
	gokeyring "github.com/zalando/go-keyring"
)

// The secrets commands work on an end-to-end encrypted app as they do on a
// server-side encrypted one. The Console is sent ciphertext only, and neither
// a key nor a value is written to disk.
func TestAgentCommandsOnAnEndToEndEncryptedApp(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	directory := withTunnelStateDirectory(t)
	proxy, proxyURL := newLeakControlProxy(t)
	engineProxyState(t, directory, proxyURL, os.Getpid())

	// A stored login, so there is a place on disk a cache could be kept in.
	agent, environment := e2etest.NewAgentKey(), e2etest.NewEnvironment()
	t.Setenv("PHASE_SERVICE_TOKEN", "")
	t.Setenv("PHASE_HOST", "")
	gokeyring.MockInit()
	const accountID = "agent-fedcba9876543210fedcba98"
	if err := config.AddUser(config.UserConfig{Host: console.server.URL, ID: accountID, PrincipalType: config.PrincipalAgent, PrincipalName: "Deploy bot"}); err != nil {
		t.Fatal(err)
	}
	if err := gokeyring.Set("phase-cli-user-"+accountID, "pss", agent.Token); err != nil {
		t.Fatal(err)
	}
	console.lookup = agent.Lookup
	onDisk := listFiles(t, filepath.Dir(config.PhaseSecretsDir))
	console.appAccess = fmt.Sprintf(`{"schemaVersion":1,"agentKey":{"wrappedKeyShare":%q},"apps":[{"connectionId":"connection-vault","connectionName":"vault-service secrets","grantId":"grant-vault",`+
		`"app":{"id":"app-vault","name":"vault-service"},"encryption":"E2E","environments":[{"id":"env-vault","name":"Development","envType":"dev","identityKey":%q,"wrappedSalt":%q,"wrappedSeed":%q}],`+
		`"access":{"read":{"effect":"allow"},"create":{"effect":"allow"},"update":{"effect":"allow"},"delete":{"effect":"allow"}},"grantExpiresAt":null}],"expired":[]}`,
		agent.WrappedKeyShare, environment.PublicKey, e2etest.Seal(environment.Salt, agent.PublicKey), e2etest.Seal(environment.Seed, agent.PublicKey))
	console.encrypted.Add("app-vault", "Development",
		environment.Secret("v-api", "/", "API_KEY", agentSecretValue, "secret"),
		environment.Secret("v-config", "/", "CONFIG_KEY", agentConfigValue, "config"),
		environment.Secret("v-dsn", "/", "DSN", "user:${API_KEY}", "config"))
	held := func() map[string]e2etest.Secret {
		byKey := map[string]e2etest.Secret{}
		for _, secret := range console.encrypted.Secrets("app-vault", "Development") {
			byKey[environment.Open(secret.Key)] = secret
		}
		return byKey
	}

	stdout, stderr, err := runPhaseCommand(t, "", "secrets", "list", "--app", "vault-service", "--show")
	if err != nil {
		t.Fatalf("list: %v (stderr=%s)", err, stderr)
	}
	for _, want := range []string{"API_KEY", "CONFIG_KEY", "DSN", agentConfigValue, "${API_KEY}", "[REDACTED]", "vault-service", "Development"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("list output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, agentSecretValue) {
		t.Fatalf("list showed a secret value to an Agent:\n%s", stdout)
	}
	stdout, _, err = runPhaseCommand(t, "", "secrets", "get", "API_KEY", "--app-id", "app-vault")
	var got map[string]any
	if err != nil || json.Unmarshal([]byte(stdout), &got) != nil || got["key"] != "API_KEY" || got["value"] != "[REDACTED]" {
		t.Fatalf("get = %s (%v)", stdout, err)
	}

	// An export hands out real values, with references resolved on this
	// machine, and tells leak protection each secret by its Phase id.
	stdout, stderr, err = runPhaseCommand(t, "", "secrets", "export", "--app-id", "app-vault", "--format", "json")
	var exported map[string]string
	if err != nil || json.Unmarshal([]byte(stdout), &exported) != nil || exported["API_KEY"] != agentSecretValue ||
		exported["CONFIG_KEY"] != agentConfigValue || exported["DSN"] != "user:"+agentSecretValue || len(exported) != 3 {
		t.Fatalf("export = %s (%v, stderr=%s)", stdout, err, stderr)
	}
	_, ids, kinds := proxy.registered()
	if !slices.Contains(ids, "secret:v-api") || !slices.Contains(ids, "secret:v-dsn") || slices.Contains(kinds, remoteapi.InventoryIDKeyName) {
		t.Fatalf("leak protection was told %v as %v", ids, kinds)
	}

	if _, stderr, err := runPhaseCommand(t, "", "secrets", "create", "new_token", "--app-id", "app-vault", "--random", "hex", "--length", "16", "--type", "sealed"); err != nil {
		t.Fatalf("create: %v %s", err, stderr)
	}
	created := held()["NEW_TOKEN"]
	generated := environment.Open(created.Value)
	if len(generated) != 16 || created.Type != "sealed" || created.Path != "/" {
		t.Fatalf("the Console holds a new secret of type %q at %q", created.Type, created.Path)
	}
	if stdout, _, err := runPhaseCommand(t, "debug-level", "secrets", "update", "config_key", "--app-id", "app-vault"); err != nil ||
		!strings.Contains(stdout, "Successfully updated the secret") || environment.Open(held()["CONFIG_KEY"].Value) != "debug-level" {
		t.Fatalf("update = %s (%v)", stdout, err)
	}
	if stdout, _, err := runPhaseCommand(t, "", "secrets", "delete", "API_KEY", "--app-id", "app-vault"); err != nil ||
		!strings.Contains(stdout, "Successfully deleted the secrets") || len(held()) != 3 || held()["API_KEY"].ID != "" {
		t.Fatalf("delete = %s (%v)", stdout, err)
	}

	calls := console.takeCalls()
	if len(encryptedCalls(calls)) == 0 {
		t.Fatal("nothing reached the end-to-end secrets API")
	}
	for _, call := range calls {
		sent := call.body + " " + call.query.Encode()
		for _, plain := range []string{agentSecretValue, agentConfigValue, generated, "debug-level", "NEW_TOKEN", "API_KEY", "CONFIG_KEY"} {
			if strings.Contains(sent, plain) {
				t.Fatalf("%s %s carried %q in the clear", call.method, call.path, plain)
			}
		}
	}
	if after := listFiles(t, filepath.Dir(config.PhaseSecretsDir)); strings.Join(after, "\n") != strings.Join(onDisk, "\n") {
		t.Fatalf("an Agent login wrote to disk:\nbefore %v\nafter  %v", onDisk, after)
	}
}

// A Workflow that may write but not read creates a secret, and says it cannot
// show it.
func TestAgentCreatesASecretItMayNotRead(t *testing.T) {
	console := newFakeAgentConsole(t)
	isolateAgentCommand(t, console.server.URL)
	environment := e2etest.NewEnvironment()
	console.appAccess = fmt.Sprintf(`{"schemaVersion":1,"agentKey":{"wrappedKeyShare":%q},"apps":[{"connectionId":"connection-vault","connectionName":"vault-service secrets","grantId":"grant-vault",`+
		`"app":{"id":"app-vault","name":"vault-service"},"encryption":"E2E","environments":[{"id":"env-vault","name":"Development","envType":"dev","identityKey":%q,"wrappedSalt":%q}],`+
		`"access":{"create":{"effect":"allow"}},"grantExpiresAt":null}],"expired":[]}`,
		agentTestKey.WrappedKeyShare, environment.PublicKey, e2etest.Seal(environment.Salt, agentTestKey.PublicKey))
	console.encrypted.Add("app-vault", "Development")
	stdout, stderr, err := runPhaseCommand(t, "a-new-value", "secrets", "create", "new_key", "--app-id", "app-vault")
	if err != nil || !strings.Contains(stdout, "Successfully created the secret") || !strings.Contains(stdout, "may write the secrets of vault-service (Development) but not read them") {
		t.Fatalf("create = %s (%v, stderr=%s)", stdout, err, stderr)
	}
	if held := console.encrypted.Secrets("app-vault", "Development"); len(held) != 1 || environment.Open(held[0].Key) != "NEW_KEY" || environment.Open(held[0].Value) != "a-new-value" {
		t.Fatalf("the Console holds %d secrets", len(held))
	}
}
