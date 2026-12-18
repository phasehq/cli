package agentapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/phasehq/golang-sdk/v2/phase/crypto"
)

// testdata/browser_agent_keys.json is written by the Console's browser code
// (frontend/utils/crypto/agents.ts); the Console's backend opens the same file.
func TestBrowserMadeTokenOpensABrowserWrappedEnvironmentKey(t *testing.T) {
	raw, err := os.ReadFile("testdata/browser_agent_keys.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != "d4901034f94f45c20955c672e449b4c15272807aa0f8d73426e9b518fda8d194" {
		t.Fatal("testdata/browser_agent_keys.json is not the file the Console's tests open")
	}
	var fixture struct {
		Token         string `json:"token"`
		TokenMaterial struct {
			IdentityKey     string `json:"identityKey"`
			WrappedKeyShare string `json:"wrappedKeyShare"`
		} `json:"tokenMaterial"`
		Environment struct {
			Seed, Salt, IdentityKey, WrappedSeed, WrappedSalt string
		} `json:"environment"`
		Secret struct {
			Key, Value, KeyDigest, EncryptedKey, EncryptedValue string
		} `json:"secret"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if tokenType, _, err := ParseDurableToken(fixture.Token); err != nil || tokenType != TokenAgent {
		t.Fatalf("the browser's token is not an Agent token this client accepts: %v", err)
	}

	listing := map[string]any{
		"schemaVersion": 1, "apps": []any{}, "expired": []any{},
		"agentKey": map[string]string{"wrappedKeyShare": fixture.TokenMaterial.WrappedKeyShare},
	}
	client, _ := listedClient(t, fixture.Token, listing)

	seed, err := client.OpenSealed(fixture.Environment.WrappedSeed)
	if err != nil || seed != fixture.Environment.Seed {
		t.Fatalf("the wrapped seed did not open to the browser's seed: %v", err)
	}
	salt, err := client.OpenSealed(fixture.Environment.WrappedSalt)
	if err != nil || salt != fixture.Environment.Salt {
		t.Fatalf("the wrapped salt did not open to the browser's salt: %v", err)
	}
	publicKey, privateKey, err := crypto.GenerateEnvKeyPair(seed)
	if err != nil || publicKey != fixture.Environment.IdentityKey {
		t.Fatalf("the seed does not give the environment's public key: %v", err)
	}
	if digest, err := crypto.Blake2bDigest(fixture.Secret.Key, salt); err != nil || digest != fixture.Secret.KeyDigest {
		t.Fatalf("key digest differs from the browser's: %v", err)
	}
	if key, err := crypto.DecryptAsymmetric(fixture.Secret.EncryptedKey, privateKey, publicKey); err != nil || key != fixture.Secret.Key {
		t.Fatalf("the secret's key did not decrypt: %v", err)
	}
	if value, err := crypto.DecryptAsymmetric(fixture.Secret.EncryptedValue, privateKey, publicKey); err != nil || value != fixture.Secret.Value {
		t.Fatalf("the secret's value did not decrypt: %v", err)
	}
	if client.agentKey.kxPublicKey != fixture.TokenMaterial.IdentityKey {
		t.Fatal("the token's public key is not the one the browser registered")
	}
}
