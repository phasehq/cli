package devicekey

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/phasehq/golang-sdk/v2/phase/dpop"
)

// proofClaims verifies a DPoP header against public with crypto/ecdsa and
// returns its claims.
func proofClaims(t *testing.T, proof string, public *ecdsa.PublicKey) map[string]any {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("the proof has %d parts, want 3", len(parts))
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != 64 {
		t.Fatalf("signature of %d bytes (%v), want raw r||s", len(signature), err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("the proof does not verify with the device key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// headerServer keeps the headers of each request it receives.
func headerServer(t *testing.T) (*httptest.Server, func() []http.Header) {
	t.Helper()
	var mu sync.Mutex
	var seen []http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	return server, func() []http.Header {
		mu.Lock()
		defer mu.Unlock()
		return append([]http.Header(nil), seen...)
	}
}

func get(t *testing.T, client *http.Client, url, authorization string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return req
}

func TestSigningIsOffUntilEnabled(t *testing.T) {
	DisableSigning()
	directory := t.TempDir()
	if _, _, err := (Store{Directory: directory}).LoadOrCreate(false); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://console.phase.invalid/service/secrets/", nil)
	req.Header.Set("Authorization", "Bearer User token")
	if err := SignRequest(req); err != nil || req.Header.Get(dpop.HeaderName) != "" {
		t.Fatalf("a request was signed with signing off: %v", err)
	}
	server, seen := headerServer(t)
	get(t, &http.Client{Transport: Transport(nil)}, server.URL+"/service/secrets/", "Bearer User token")
	if seen()[0].Get(dpop.HeaderName) != "" {
		t.Fatal("the transport signed with signing off")
	}
}

func TestTransportSignsEveryRequestWithAPhaseToken(t *testing.T) {
	directory := t.TempDir()
	store := Store{Directory: directory}
	key, _, err := store.LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	EnableSigning(store)
	t.Cleanup(DisableSigning)

	server, seen := headerServer(t)
	client := &http.Client{Transport: Transport(http.DefaultTransport)}
	target := server.URL + "/service/public/v1/agents/config/?workflow=1"
	sent := get(t, client, target, "Bearer Agent agent-token")
	get(t, client, target, "Bearer User user-token")
	get(t, client, target, "")

	headers := seen()
	if len(headers) != 3 {
		t.Fatalf("%d requests received", len(headers))
	}
	public := key.Public().(*ecdsa.PublicKey)
	for index, token := range []string{"agent-token", "user-token"} {
		values := headers[index].Values(dpop.HeaderName)
		if len(values) != 1 {
			t.Fatalf("request %d carried %d DPoP headers, want one", index, len(values))
		}
		claims := proofClaims(t, values[0], public)
		hash := sha256.Sum256([]byte(token))
		if claims["htm"] != "GET" || claims["htu"] != server.URL+"/service/public/v1/agents/config/" ||
			claims["ath"] != base64.RawURLEncoding.EncodeToString(hash[:]) {
			t.Fatalf("request %d: claims = %v", index, claims)
		}
	}
	if headers[2].Get(dpop.HeaderName) != "" {
		t.Fatal("a request with no token was signed")
	}
	// The caller's own request is left as it was given.
	if sent.Header.Get(dpop.HeaderName) != "" {
		t.Fatal("the transport changed the caller's request")
	}
}

func TestSignRequestSignsInPlaceForTheSDKHook(t *testing.T) {
	store := Store{Directory: t.TempDir()}
	key, _, err := store.LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	EnableSigning(store)
	t.Cleanup(DisableSigning)
	req, _ := http.NewRequest(http.MethodPost, "https://console.phase.invalid/service/secrets/", nil)
	req.Header.Set("Authorization", "Bearer ServiceAccount service-token")
	if err := SignRequest(req); err != nil {
		t.Fatal(err)
	}
	claims := proofClaims(t, req.Header.Get(dpop.HeaderName), key.Public().(*ecdsa.PublicKey))
	if claims["htm"] != "POST" || claims["htu"] != "https://console.phase.invalid/service/secrets/" {
		t.Fatalf("claims = %v", claims)
	}
	if err := SignRequest(nil); err != nil {
		t.Fatalf("a nil request: %v", err)
	}
}

func TestRequestsGoOutUnsignedWithoutAUsableKey(t *testing.T) {
	t.Cleanup(DisableSigning)
	server, seen := headerServer(t)
	client := &http.Client{Transport: Transport(nil)}

	// No device key on this machine.
	EnableSigning(Store{Directory: t.TempDir()})
	get(t, client, server.URL, "Bearer User token")

	// A key on record that cannot be loaded here.
	directory := t.TempDir()
	if _, _, err := (Store{Directory: directory, Hardware: &fakeHardware{}}).LoadOrCreate(false); err != nil {
		t.Fatal(err)
	}
	EnableSigning(Store{Directory: directory})
	get(t, client, server.URL, "Bearer User token")

	// A key that loads and then cannot sign.
	failing := t.TempDir()
	hardware := &fakeHardware{}
	if _, _, err := (Store{Directory: failing, Hardware: hardware}).LoadOrCreate(false); err != nil {
		t.Fatal(err)
	}
	EnableSigning(Store{Directory: failing, Hardware: &fakeHardware{brokenSigner: true}})
	get(t, client, server.URL, "Bearer User token")
	req, _ := http.NewRequest(http.MethodGet, server.URL, nil)
	req.Header.Set("Authorization", "Bearer User token")
	if err := SignRequest(req); err == nil || req.Header.Get(dpop.HeaderName) != "" {
		t.Fatalf("a key that cannot sign: err = %v, header set = %v", err, req.Header.Get(dpop.HeaderName) != "")
	}

	headers := seen()
	if len(headers) != 3 {
		t.Fatalf("%d requests received, want every one sent", len(headers))
	}
	for index, header := range headers {
		if header.Get(dpop.HeaderName) != "" {
			t.Fatalf("request %d carried a DPoP header", index)
		}
		if header.Get("Authorization") != "Bearer User token" {
			t.Fatalf("request %d lost its token", index)
		}
	}
}

func TestALoginsKeyIsUsedAtOnce(t *testing.T) {
	t.Cleanup(DisableSigning)
	directory := t.TempDir()
	store := Store{Directory: directory}
	EnableSigning(store)
	req := func() *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "https://console.phase.invalid/service/secrets/tokens/", nil)
		r.Header.Set("Authorization", "Bearer User token")
		return r
	}
	// The first look finds no key, and the process does not look again for a
	// while.
	first := req()
	if err := SignRequest(first); err != nil || first.Header.Get(dpop.HeaderName) != "" {
		t.Fatalf("signed with no key: %v", err)
	}
	key, _, err := store.LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	second := req()
	if err := SignRequest(second); err != nil || second.Header.Get(dpop.HeaderName) != "" {
		t.Fatalf("the missing key was looked for again at once: %v", err)
	}
	// The login that made the key hands it over, and it signs from then on.
	UseForSigning(key)
	third := req()
	if err := SignRequest(third); err != nil {
		t.Fatal(err)
	}
	proofClaims(t, third.Header.Get(dpop.HeaderName), key.Public().(*ecdsa.PublicKey))
}

func TestTransportWrapsOnce(t *testing.T) {
	wrapped := Transport(http.DefaultTransport)
	if Transport(wrapped) != wrapped {
		t.Fatal("a signing transport was wrapped again")
	}
	// Closing idle connections reaches the transport underneath.
	base := &closingTransport{}
	(&http.Client{Transport: Transport(base)}).CloseIdleConnections()
	if !base.closed {
		t.Fatal("CloseIdleConnections did not reach the wrapped transport")
	}
}

type closingTransport struct{ closed bool }

func (c *closingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not used")
}
func (c *closingTransport) CloseIdleConnections() { c.closed = true }
