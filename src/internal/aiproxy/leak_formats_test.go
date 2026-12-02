package aiproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/pkg/censor"
)

// Known credential formats are an Agent's setting in the Console, off unless
// it is turned on. Values stored in Phase, Phase's own tokens and the Phase
// canary are looked for whatever it says.

const formatsTestPhaseToken = "pss_user:v1:" + "a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4" +
	":e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8e5f6a7b8" +
	":c9d0e1f2c9d0e1f2c9d0e1f2c9d0e1f2c9d0e1f2c9d0e1f2c9d0e1f2c9d0e1f2" +
	":a3b4c5d6a3b4c5d6a3b4c5d6a3b4c5d6a3b4c5d6a3b4c5d6a3b4c5d6a3b4c5d6"

// sendFormatsCheck sends a conversation that holds a stored value, a Phase
// token, both canaries and a Stripe key Phase does not store, and returns what
// the provider was sent.
func sendFormatsCheck(t *testing.T, rig *leakRig) string {
	t.Helper()
	registerLeakValues(t, rig.guard, map[string]string{"stored": leakSecretSix})
	text := strings.Join([]string{"stored " + leakSecretSix, "token " + formatsTestPhaseToken, censor.CanaryPrompt(), "formats " + censor.FormatCanary(), "STRIPE_KEY=" + leakSecretOne}, "\n")
	postMessages(t, rig.client(rig.phaseRoots), "https://api.anthropic.com/v1/messages", anthropicBody(text), "")
	return string(rig.lastReceived().body)
}

func TestWithCredentialFormatsOffOnlyWhatIsAlwaysLookedForIsReplaced(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	rig.guard.setLeakProtection(nil)
	received := sendFormatsCheck(t, rig)
	for name, value := range map[string]string{"the stored value": leakSecretSix, "the Phase token": formatsTestPhaseToken, "the Phase canary": censor.Canary()} {
		if strings.Contains(received, value) {
			t.Errorf("%s reached the provider", name)
		}
	}
	if !strings.Contains(received, canaryPlaceholder(rig)) {
		t.Error("the Phase canary was not replaced with its placeholder")
	}
	for name, value := range map[string]string{"the Stripe key": leakSecretOne, "the formats canary": censor.FormatCanary()} {
		if !strings.Contains(received, value) {
			t.Errorf("%s was replaced with the known credential formats off", name)
		}
	}
	if rig.guard.status().CredentialFormats {
		t.Error("status says known credential formats are looked for")
	}
}

func TestWithCredentialFormatsOnTheyAreReplacedToo(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	rig.guard.setLeakProtection(&agentapi.RuntimeLeakProtection{CredentialFormats: true})
	received := sendFormatsCheck(t, rig)
	for name, value := range map[string]string{"the stored value": leakSecretSix, "the Phase token": formatsTestPhaseToken, "the Phase canary": censor.Canary(), "the Stripe key": leakSecretOne, "the formats canary": censor.FormatCanary()} {
		if strings.Contains(received, value) {
			t.Errorf("%s reached the provider", name)
		}
	}
	if !rig.guard.status().CredentialFormats {
		t.Error("status does not say known credential formats are looked for")
	}
}

// The setting is the Console's word in each config the running proxy takes
// in, so a change there takes effect with the next refresh; a config that
// does not name it means off, as does a guard nothing was said to.
func TestCredentialFormatsFollowEachRefreshedConfig(t *testing.T) {
	var mu sync.Mutex
	var answer map[string]any
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(answer)
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	session := emptyProxySession(t, client)
	state, err := newRuntimeStateWithCapability(session, "formats-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	guard, err := newLeakGuard(leakModeCensor)
	if err != nil {
		t.Fatal(err)
	}
	match := guard.hosts.lookup("api.anthropic.com")
	check := func(want bool, when string) {
		t.Helper()
		// What a conversation is scanned with, and what status says.
		full := guard.scanOptionsFor(match, "/v1/messages").Rules == nil
		if full != want || guard.status().CredentialFormats != want {
			t.Fatalf("%s: known credential formats applied %t, in status %t, want %t", when, full, guard.status().CredentialFormats, want)
		}
	}
	check(false, "a new guard")
	followLeakSettings(guard, state, session.Config)
	check(false, "a config with no leakProtection")
	for generation, setting := range []any{map[string]any{"credentialFormats": true}, nil, map[string]any{"credentialFormats": true}, map[string]any{"credentialFormats": false}} {
		config := map[string]any{"schemaVersion": 1, "run": testRun, "configGeneration": generation + 2, "configEnv": map[string]string{}, "connections": []any{}}
		if setting != nil {
			config["leakProtection"] = setting
		}
		mu.Lock()
		answer = config
		mu.Unlock()
		if _, err := state.refreshConfig(context.Background()); err != nil {
			t.Fatal(err)
		}
		check(setting != nil && setting.(map[string]any)["credentialFormats"] == true, fmt.Sprintf("a refresh with leakProtection %v", setting))
	}
}
