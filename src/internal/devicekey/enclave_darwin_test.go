//go:build darwin

package devicekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"testing"
	"time"

	"github.com/phasehq/golang-sdk/v2/phase/dpop"
)

// TestSecureEnclaveKey uses this Mac's real Secure Enclave, so it runs only
// when asked for by hand:
//
//	PHASE_TEST_SECURE_ENCLAVE=1 go test ./internal/devicekey/ -run TestSecureEnclaveKey -v
//
// The key it makes is not permanent: nothing is written to the keychain, and
// the wrapped blob lives in a temporary directory that is removed.
func TestSecureEnclaveKey(t *testing.T) {
	if os.Getenv("PHASE_TEST_SECURE_ENCLAVE") != "1" {
		t.Skip("set PHASE_TEST_SECURE_ENCLAVE=1 to use this Mac's Secure Enclave")
	}
	hardware := SecureEnclave()
	signer, blob, err := hardware.Create()
	if err != nil {
		t.Fatalf("make a Secure Enclave key: %v", err)
	}
	t.Logf("made a Secure Enclave key; its wrapped blob is %d bytes", len(blob))
	public := signer.Public().(*ecdsa.PublicKey)

	digest := sha256.Sum256([]byte("phase device key"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !ecdsa.VerifyASN1(public, digest[:], signature) {
		t.Fatal("the Secure Enclave signature does not verify with crypto/ecdsa")
	}
	if _, err := signer.Sign(rand.Reader, digest[:8], crypto.SHA256); err == nil {
		t.Fatal("a short digest was signed")
	}

	// The blob restores the same key, and that key signs too.
	restored, err := hardware.Restore(blob)
	if err != nil {
		t.Fatalf("restore from the blob: %v", err)
	}
	if !restored.Public().(*ecdsa.PublicKey).Equal(public) {
		t.Fatal("the restored key is another key")
	}
	const rounds = 20
	start := time.Now()
	for range rounds {
		signature, err = restored.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatalf("sign with the restored key: %v", err)
		}
		if !ecdsa.VerifyASN1(public, digest[:], signature) {
			t.Fatal("the restored key's signature does not verify")
		}
	}
	t.Logf("%.1f ms per signature", float64(time.Since(start).Microseconds())/1000/rounds)
	if _, err := hardware.Restore([]byte("not a blob")); err == nil {
		t.Fatal("bytes that are no blob were restored as a key")
	}

	// The whole path a login takes: made in the enclave, kept as a blob in a
	// file, loaded again, and used for a device proof.
	store := Store{Directory: t.TempDir(), Hardware: hardware}
	key, created, err := store.LoadOrCreate(false)
	if err != nil || !created {
		t.Fatalf("created = %v, err = %v", created, err)
	}
	if key.Kind() != KindSecureEnclave {
		t.Fatalf("kind = %q: the Secure Enclave key was not kept", key.Kind())
	}
	loaded, err := store.Load()
	if err != nil || loaded.PublicKeyHex() != key.PublicKeyHex() {
		t.Fatalf("load the stored key: %v", err)
	}
	proof, err := dpop.Proof(loaded, "GET", "https://console.phase.invalid/service/secrets/tokens/", "token")
	if err != nil {
		t.Fatalf("device proof: %v", err)
	}
	proofClaims(t, proof, loaded.Public().(*ecdsa.PublicKey))
	raw, err := dpop.SignRaw(loaded, []byte("phase-webauth-device-v1\n9b2e4c61f0a87d35e2c94b1076af3d58c41e7b920d6fa3158e04c7b2916d5fa0"))
	if err != nil || len(raw) != 64 {
		t.Fatalf("session binding signature: %d bytes, %v", len(raw), err)
	}
}
