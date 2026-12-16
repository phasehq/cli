package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/deviceinfo"
	"github.com/phasehq/cli/internal/devicekey"
	"github.com/phasehq/cli/pkg/config"
	"github.com/phasehq/cli/pkg/keyring"
	"github.com/phasehq/cli/pkg/phase"
	"github.com/phasehq/golang-sdk/v2/phase/crypto"
	"github.com/phasehq/golang-sdk/v2/phase/dpop"
	"github.com/phasehq/golang-sdk/v2/phase/network"
	"github.com/phasehq/golang-sdk/v2/phase/xwing"
	"github.com/spf13/cobra"
	gokeyring "github.com/zalando/go-keyring"
	"golang.org/x/crypto/blake2b"
)

// Tokens the fake Console's page hands out. They have the shape of Phase
// tokens and open nothing.
var (
	relayUserToken    = "pss_user:v1:" + strings.Repeat("1a", 32) + ":" + strings.Repeat("2b", 32) + ":" + strings.Repeat("3c", 32) + ":" + strings.Repeat("4d", 32)
	relayServiceToken = "pss_service:v2:" + strings.Repeat("5e", 32) + ":" + strings.Repeat("6f", 32) + ":" + strings.Repeat("7a", 32) + ":" + strings.Repeat("8b", 32)
)

const (
	relayUserID    = "0b5c0a6e-2f6b-4e3a-9a52-1c2d3e4f5a6b"
	relayServiceID = "7d1e2f30-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
	relaySessionID = "Zk3vN0qXh2s8Jc4LwP1tQg"
)

var relayPollSecret = strings.Repeat("c0ffee42", 8)

// relayAnswer is one scripted answer of the fake Console.
type relayAnswer struct {
	status int
	header map[string]string
	body   string
}

// relayConsole is a Console that speaks the relayed login: open, poll and
// complete, and the two calls a login makes to check the token it got. It
// checks every open request against the contract's rules.
type relayConsole struct {
	t      *testing.T
	server *httptest.Server

	mu sync.Mutex
	// openAnswers and pollAnswers are given in order, one per request; after
	// them an open is accepted and a poll answers with final.
	openAnswers []relayAnswer
	pollAnswers []relayAnswer
	// final is what a poll answers once the script is used up: "complete",
	// "denied", "pending" or "expired".
	final string
	// What the approval page made: the token, and for a personal access
	// token the email.
	token, email string
	// wrapped overrides the whole payload when set.
	wrapped string
	// sealTo overrides the key the page seals to.
	sealTo string
	// wrappedFor, when set, makes the whole answer from the session key the
	// CLI sent.
	wrappedFor func(sessionKeyHex string) string
	// payloadExtras is added to the payload beside pss and email.
	payloadExtras map[string]any
	// offlineAccess is the token's offline_access as the Console reports it,
	// or empty for a Console older than the setting.
	offlineAccess string
	// life and pollInterval are what an accepted open states.
	life         time.Duration
	pollInterval int

	opens     []map[string]any
	openSizes []int
	polls     int
	completes int
	// sequence is the order of the calls that matter to "complete comes last".
	sequence []string
	// checks are the headers of the token checks that followed the login.
	checks []http.Header
}

func newRelayConsole(t *testing.T) *relayConsole {
	t.Helper()
	console := &relayConsole{t: t, final: "complete", token: relayUserToken, email: "ada@example.invalid", life: 10 * time.Minute, pollInterval: 2}
	console.server = httptest.NewServer(http.HandlerFunc(console.serve))
	t.Cleanup(console.server.Close)
	return console
}

func (c *relayConsole) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/service/webauth/v2/" && r.Method == http.MethodPost:
		c.sequence = append(c.sequence, "open")
		c.open(w, r, body)
	case r.URL.Path == "/service/webauth/v2/"+relaySessionID+"/" && r.Method == http.MethodGet:
		c.sequence = append(c.sequence, "poll")
		c.poll(w, r)
	case r.URL.Path == "/service/webauth/v2/"+relaySessionID+"/complete/" && r.Method == http.MethodPost:
		c.sequence = append(c.sequence, "complete")
		if r.Header.Get(webAuthSecretHeader) != relayPollSecret {
			c.t.Errorf("complete came without the poll secret")
		}
		c.completes++
		_, _ = w.Write([]byte(`{"ok":true}`))
	case r.URL.Path == "/service/secrets/tokens/" && r.Method == http.MethodGet:
		c.sequence = append(c.sequence, "check")
		c.checks = append(c.checks, r.Header.Clone())
		switch r.Header.Get("Authorization") {
		case "Bearer User " + strings.Repeat("1a", 32):
			offline := ""
			if c.offlineAccess != "" {
				offline = `"offline_access":` + c.offlineAccess + `,`
			}
			_, _ = w.Write([]byte(`{"user_id":"` + relayUserID + `","offline_enabled":false,` + offline + `"organisation":{"id":"org-1","name":"Example Org"},"wrapped_key_share":"share","apps":[]}`))
		case "Bearer ServiceAccount " + strings.Repeat("5e", 32):
			_, _ = w.Write([]byte(`{"account_id":"` + relayServiceID + `","offline_enabled":false,"organisation":{"id":"org-1","name":"Example Org"},"wrapped_key_share":"share","apps":[]}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Invalid token"}`))
		}
	case r.URL.Path == "/service/public/v1/agents/identity/" && r.Method == http.MethodGet:
		c.sequence = append(c.sequence, "check")
		c.checks = append(c.checks, r.Header.Clone())
		if r.Header.Get("Authorization") != "Bearer Agent "+agentTestLookup {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"schemaVersion":1,"principalType":"agent","agent":{"id":"agent-orders","name":"orders Agent"},` +
			`"workflow":{"id":"workflow-orders","name":"orders"},"organization":{"id":"org-orders","name":"an organisation"}}`))
	default:
		c.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (c *relayConsole) answer(w http.ResponseWriter, answer relayAnswer) {
	for name, value := range answer.header {
		w.Header().Set(name, value)
	}
	w.WriteHeader(answer.status)
	_, _ = w.Write([]byte(answer.body))
}

func (c *relayConsole) open(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Header.Get("Content-Type") != "application/json" {
		c.t.Errorf("open: Content-Type = %q", r.Header.Get("Content-Type"))
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get(webAuthSecretHeader) != "" || r.Header.Get(dpop.HeaderName) != "" {
		c.t.Errorf("open carried a credential header")
	}
	var request map[string]any
	if err := json.Unmarshal(body, &request); err != nil {
		c.t.Errorf("open: body is not JSON: %v", err)
	}
	c.opens = append(c.opens, request)
	c.openSizes = append(c.openSizes, len(body))
	if problem := checkRelayOpenRequest(body, request); problem != "" {
		c.t.Errorf("open request breaks the contract: %s", problem)
		c.answer(w, relayAnswer{status: http.StatusBadRequest, body: `{"detail":"` + problem + `"}`})
		return
	}
	if len(c.openAnswers) > 0 {
		next := c.openAnswers[0]
		c.openAnswers = c.openAnswers[1:]
		c.answer(w, next)
		return
	}
	expires := time.Now().Add(c.life).UTC().Format("2006-01-02T15:04:05.000000-07:00")
	c.answer(w, relayAnswer{status: http.StatusCreated, body: fmt.Sprintf(
		`{"sessionId":%q,"pollSecret":%q,"expiresAt":%q,"pollInterval":%d}`, relaySessionID, relayPollSecret, expires, c.pollInterval)})
}

func (c *relayConsole) poll(w http.ResponseWriter, r *http.Request) {
	c.polls++
	if r.Header.Get(webAuthSecretHeader) != relayPollSecret {
		// Unknown, expired and a wrong secret all look the same.
		c.t.Errorf("poll came without the poll secret")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Header.Get("Authorization") != "" {
		c.t.Errorf("poll carried an Authorization header")
	}
	if len(c.pollAnswers) > 0 {
		next := c.pollAnswers[0]
		c.pollAnswers = c.pollAnswers[1:]
		c.answer(w, next)
		return
	}
	switch c.final {
	case "pending":
		_, _ = w.Write([]byte(`{"status":"pending","wrappedPayload":null}`))
	case "denied":
		_, _ = w.Write([]byte(`{"status":"denied","wrappedPayload":null}`))
	case "expired":
		w.WriteHeader(http.StatusNotFound)
	default:
		answer, _ := json.Marshal(map[string]any{"status": "complete", "wrappedPayload": c.payload()})
		_, _ = w.Write(answer)
	}
}

// payload seals the token the way the approval page does: to the session
// key the CLI put in its open request.
func (c *relayConsole) payload() string {
	if c.wrapped != "" {
		return c.wrapped
	}
	if c.wrappedFor != nil {
		sent, _ := c.opens[len(c.opens)-1]["publicKey"].(string)
		return c.wrappedFor(sent)
	}
	key := c.sealTo
	if key == "" {
		key, _ = c.opens[len(c.opens)-1]["publicKey"].(string)
	}
	payload := map[string]any{}
	payload["pss"] = relaySeal(c.t, c.token, key, relaySessionID, "pss")
	if c.email != "" {
		payload["email"] = relaySeal(c.t, c.email, key, relaySessionID, "email")
	}
	for name, value := range c.payloadExtras {
		payload[name] = value
	}
	encoded, _ := json.Marshal(payload)
	return string(encoded)
}

func (c *relayConsole) snapshot() (opens []map[string]any, polls, completes int, sequence []string, checks []http.Header) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]map[string]any(nil), c.opens...), c.polls, c.completes, append([]string(nil), c.sequence...), append([]http.Header(nil), c.checks...)
}

var relayLowerHex = regexp.MustCompile(`^[0-9a-f]+$`)

// relaySeal seals one field of a login's answer the way the approval page
// does: to the session key, for that login request and that field, on the
// Console the CLI opened the request on (the test server, at 127.0.0.1).
func relaySeal(t *testing.T, value, sessionKeyHex, sessionID, field string) string {
	t.Helper()
	return relaySealOn(t, "127.0.0.1", value, sessionKeyHex, sessionID, field)
}

// relaySealOn seals as the approval page of the Console at consoleHost does.
func relaySealOn(t *testing.T, consoleHost, value, sessionKeyHex, sessionID, field string) string {
	t.Helper()
	sessionKey, err := hex.DecodeString(sessionKeyHex)
	if err != nil {
		t.Fatalf("the session key is not hex: %v", err)
	}
	sealed, err := xwing.Seal([]byte(value), sessionKey, "phase-webauth-seal-v1\n"+consoleHost+"\n"+sessionID+"\n"+field)
	if err != nil {
		t.Fatalf("seal %s: %v", field, err)
	}
	return sealed
}

// relayLinkKey is the link's last part for a session key: the key's
// BLAKE2b-256 hash, worked out here apart from the code under test.
func relayLinkKey(t *testing.T, sessionKeyHex string) string {
	t.Helper()
	sessionKey, err := hex.DecodeString(sessionKeyHex)
	if err != nil {
		t.Fatalf("the session key is not hex: %v", err)
	}
	digest := blake2b.Sum256(sessionKey)
	return hex.EncodeToString(digest[:])
}

// checkRelayOpenRequest applies the contract's rules for an open request
// (section 4.1) and returns what is wrong, or "".
func checkRelayOpenRequest(body []byte, request map[string]any) string {
	if len(body) > 8192 {
		return fmt.Sprintf("body of %d bytes, over 8192", len(body))
	}
	text := func(container map[string]any, name string, limit int, required bool) string {
		value, present := container[name]
		if !present {
			if required {
				return name + " is missing"
			}
			return ""
		}
		str, ok := value.(string)
		if !ok {
			return name + " is not text"
		}
		if utf8.RuneCountInString(str) > limit {
			return fmt.Sprintf("%s is %d characters, over %d", name, utf8.RuneCountInString(str), limit)
		}
		if str != deviceinfo.Clean(str, limit) {
			return name + " carries control or invisible characters, or outer spaces"
		}
		return ""
	}
	publicKey, _ := request["publicKey"].(string)
	if len(publicKey) != 2*xwing.PublicKeySize || !relayLowerHex.MatchString(publicKey) {
		return "publicKey is not 2432 lowercase hex characters"
	}
	if value, present := request["requestedType"]; present && value != "personal" && value != "service_account" && value != "agent" {
		return fmt.Sprintf("requestedType = %v", value)
	}
	if problem := text(request, "tokenName", 64, false); problem != "" {
		return problem
	}
	if value, present := request["requestedLifetime"]; present {
		seconds, ok := value.(float64)
		if !ok || seconds != float64(int64(seconds)) || seconds < 60 || seconds > 315360000 {
			return fmt.Sprintf("requestedLifetime = %v", value)
		}
	}
	client, ok := request["client"].(map[string]any)
	if !ok {
		return "client is missing"
	}
	for name, limit := range map[string]int{
		"cliVersion": 32, "os": 32, "modelId": 32, "terminal": 32, "aiTool": 32,
		"osVersion": 64, "model": 64, "chip": 64, "user": 64, "arch": 16, "kind": 16, "hostname": 128,
	} {
		if problem := text(client, name, limit, false); problem != "" {
			return "client." + problem
		}
	}
	switch client["kind"] {
	case "laptop", "desktop", "server", "vm", "container", "unknown":
	default:
		return fmt.Sprintf("client.kind = %v", client["kind"])
	}
	for _, name := range []string{"ssh", "container", "ci"} {
		if _, ok := client[name].(bool); !ok {
			return "client." + name + " is not a boolean"
		}
	}
	for name := range client {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "serial") || strings.Contains(lower, "uuid") || strings.Contains(lower, "mac") {
			return "client carries a hardware identifier: " + name
		}
	}
	rawDevice, present := request["device"]
	if !present {
		return ""
	}
	device, ok := rawDevice.(map[string]any)
	if !ok {
		return "device is not an object"
	}
	if problem := text(device, "name", 64, true); problem != "" || device["name"] == "" {
		return "device.name: " + problem
	}
	if kind := device["keyKind"]; kind != "secure_enclave" && kind != "software" {
		return fmt.Sprintf("device.keyKind = %v", kind)
	}
	devicePublic, _ := device["publicKey"].(string)
	if len(devicePublic) != 130 || !relayLowerHex.MatchString(devicePublic) {
		return "device.publicKey is not 130 lowercase hex characters"
	}
	point, _ := hex.DecodeString(devicePublic)
	parsed, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return "device.publicKey is not a P-256 point"
	}
	signature, _ := device["signature"].(string)
	if len(signature) != 86 {
		return fmt.Sprintf("device.signature is %d characters, want 86", len(signature))
	}
	raw, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(raw) != 64 {
		return "device.signature is not base64url of 64 bytes"
	}
	issuedAt, ok := device["issuedAt"].(float64)
	if !ok || issuedAt != float64(int64(issuedAt)) || issuedAt <= 0 {
		return fmt.Sprintf("device.issuedAt = %v", device["issuedAt"])
	}
	signed := func(container map[string]any, name string) string {
		value, _ := container[name].(string)
		return value
	}
	message := strings.Join([]string{
		"phase-webauth-device-v2", publicKey, strconv.FormatInt(int64(issuedAt), 10), signed(device, "keyKind"),
		signed(client, "kind"), signed(client, "os"), signed(client, "osVersion"), signed(client, "model"), signed(client, "chip"),
		signed(device, "name"),
	}, "\n")
	digest := sha256.Sum256([]byte(message))
	if !ecdsa.Verify(parsed, digest[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
		return "device.signature does not verify over the session-binding message"
	}
	return ""
}

// relayClock stands in for the clock and for waiting: a wait returns at
// once, is recorded, and moves the clock on by its length.
type relayClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func fakeRelayClock(t *testing.T) *relayClock {
	t.Helper()
	clock := &relayClock{now: time.Now()}
	originalNow, originalSleep := webAuthNow, webAuthSleep
	webAuthNow = func() time.Time {
		clock.mu.Lock()
		defer clock.mu.Unlock()
		return clock.now
	}
	webAuthSleep = func(ctx context.Context, wait time.Duration) error {
		clock.mu.Lock()
		defer clock.mu.Unlock()
		clock.waits = append(clock.waits, wait)
		clock.now = clock.now.Add(wait)
		return ctx.Err()
	}
	t.Cleanup(func() { webAuthNow, webAuthSleep = originalNow, originalSleep })
	return clock
}

func (c *relayClock) waited() ([]time.Duration, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var total time.Duration
	for _, wait := range c.waits {
		total += wait
	}
	return append([]time.Duration(nil), c.waits...), total
}

// isolateLogin gives a login test a throwaway home and config, go-keyring's
// in-memory keystore, a device key store on both of them with no hardware,
// no token in the environment, and a clock that does not wait.
func isolateLogin(t *testing.T, host string) *relayClock {
	t.Helper()
	// A test that ran a command without resetting its flags ("auth --help")
	// leaves them set for the next run of that command in this process.
	resetCommandFlags(rootCmd)
	isolateAgentCommand(t, host)
	t.Setenv("PHASE_SERVICE_TOKEN", "")
	gokeyring.MockInit()
	t.Cleanup(gokeyring.MockInit)
	originalStore := deviceKeyStore
	deviceKeyStore = func() devicekey.Store {
		return devicekey.Store{Directory: config.PhaseSecretsDir, Keyring: devicekey.OSKeyring{}}
	}
	t.Cleanup(func() { deviceKeyStore = originalStore })
	return fakeRelayClock(t)
}

func savedLogin(t *testing.T, id string) config.UserConfig {
	t.Helper()
	saved, err := config.LoadConfig()
	if err != nil {
		t.Fatalf("no login was saved: %v", err)
	}
	for _, user := range saved.PhaseUsers {
		if user.ID == id {
			return user
		}
	}
	t.Fatalf("login %s was not saved: %+v", id, saved.PhaseUsers)
	return config.UserConfig{}
}

func noLoginSaved(t *testing.T) {
	t.Helper()
	if saved, err := config.LoadConfig(); err == nil && len(saved.PhaseUsers) > 0 {
		t.Fatalf("a login was saved: %+v", saved.PhaseUsers)
	}
}

// neverPrinted fails the test if any of the secrets shows in the output.
func neverPrinted(t *testing.T, output string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(output, secret) {
			t.Fatalf("the output carries a secret:\n%s", strings.ReplaceAll(output, secret, "[the secret]"))
		}
	}
}

// The link key for one session key and its code in one request, as libsodium
// works them out in the browser: the key pair is the one in libsodium's own
// X-Wing test (seed 00 01 02 ... 1f). The Console's tests hold the page to the
// same values, and its backend to the same device binding.
func TestWebAuthLinkKeyAndVerificationCodeVector(t *testing.T) {
	seed := make([]byte, xwing.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	sessionKey, err := xwing.NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	linkKey := webAuthLinkKey(sessionKey.PublicKey())
	if got := hex.EncodeToString(linkKey); got != "3153bedde9d5e8406a7874c46d5f58f1706fcf133b8975b20c35319dfd540157" {
		t.Fatalf("link key = %s", got)
	}
	if code := webAuthVerificationCode("Zk3vN0qXh2s8Jc4LwP1tQg", linkKey); code != "CC9E-259D" {
		t.Fatalf("verification code = %q, want CC9E-259D", code)
	}
	// The same key in another request has another code.
	if code := webAuthVerificationCode("Zk3vN0qXh2s8Jc4LwP1tQh", linkKey); code == "CC9E-259D" {
		t.Fatalf("the verification code does not depend on the request id")
	}
	sessionKeyHex := hex.EncodeToString(sessionKey.PublicKey())
	machine := webAuthClient{Kind: "laptop", OS: "macOS", OSVersion: "27.2.1", Model: "MacBook Pro", Chip: "Apple M3 Max", Hostname: "not signed"}
	binding := webAuthDeviceBinding(sessionKeyHex, 1765800000, "secure_enclave", machine, "Nimish\u2019s MacBook Pro")
	want := "phase-webauth-device-v2\n" + sessionKeyHex + "\n1765800000\nsecure_enclave\nlaptop\nmacOS\n27.2.1\nMacBook Pro\nApple M3 Max\nNimish\u2019s MacBook Pro"
	if string(binding) != want {
		t.Fatalf("device binding message = %q", binding)
	}
	if digest := sha256.Sum256(binding); hex.EncodeToString(digest[:]) != "22f9d620eaa7bfa57c1a8630d59bf79303f3fece86b732f3871e0ebd177d921b" {
		t.Fatalf("device binding message SHA-256 = %x", digest)
	}
	if context := webAuthSealContext("console.example.com", "Zk3vN0qXh2s8Jc4LwP1tQg", "pss"); context != "phase-webauth-seal-v1\nconsole.example.com\nZk3vN0qXh2s8Jc4LwP1tQg\npss" {
		t.Fatalf("seal context = %q", context)
	}
	// The Console's name is its hostname as a browser's address bar has it.
	for host, want := range map[string]string{
		"https://console.phase.dev":         "console.phase.dev",
		"https://Console.Example.COM:8443/": "console.example.com",
		"http://localhost:3000":             "localhost",
		"https://127.0.0.1":                 "127.0.0.1",
		"https://[::1]:8443":                "[::1]",
		"https://phase.bücher.example":      "phase.xn--bcher-kva.example",
		"https://phase.internal:8443/":      "phase.internal",
	} {
		if got := webAuthSealHost(host); got != want {
			t.Fatalf("webAuthSealHost(%q) = %q, want %q", host, got, want)
		}
	}
	// Any key gives a code of the same shape.
	if code := webAuthVerificationCode(relaySessionID, make([]byte, 32)); !regexp.MustCompile(`^[0-9A-F]{4}-[0-9A-F]{4}$`).MatchString(code) {
		t.Fatalf("verification code = %q", code)
	}
}

func TestRelayedLoginStoresAPersonalAccessToken(t *testing.T) {
	console := newRelayConsole(t)
	lifetime := int64(2592000)
	console.payloadExtras = map[string]any{"pinned": true, "lifetime": lifetime}
	console.pollAnswers = []relayAnswer{
		{status: 200, body: `{"status":"pending","wrappedPayload":null}`},
		{status: 200, body: `{"status":"pending","wrappedPayload":null}`},
	}
	clock := isolateLogin(t, console.server.URL)

	stdout, stderr, err := runPhaseCommand(t, "", "auth")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	opens, polls, completes, sequence, checks := console.snapshot()
	if len(opens) != 1 || polls != 3 || completes != 1 {
		t.Fatalf("%d opens, %d polls, %d completes\nstdout:\n%s\nstderr:\n%s", len(opens), polls, completes, stdout, stderr)
	}
	// Complete is the last thing the Console hears: after the token was
	// checked and the login stored.
	if got := strings.Join(sequence, " "); got != "open poll poll poll check check complete" {
		t.Fatalf("calls = %s", got)
	}

	// The open request: this login's key, the default name, no asks, the
	// machine's details and the device key.
	open := opens[0]
	sessionKeyHex := open["publicKey"].(string)
	if open["tokenName"] != "tester@test-machine" {
		t.Fatalf("tokenName = %v", open["tokenName"])
	}
	for _, absent := range []string{"requestedType", "requestedLifetime"} {
		if _, present := open[absent]; present {
			t.Fatalf("%s was sent with no flag set: %v", absent, open[absent])
		}
	}
	client := open["client"].(map[string]any)
	wantClient := map[string]any{
		"os": "TestOS", "osVersion": "1.2.3", "arch": "arm64", "kind": "laptop", "model": "Test Book", "chip": "Test Chip",
		"modelId": "Test1,1", "hostname": "test-machine.local", "user": "tester", "terminal": "", "aiTool": "",
		"ssh": false, "container": false, "ci": false,
	}
	for name, want := range wantClient {
		if client[name] != want {
			t.Fatalf("client.%s = %v, want %v", name, client[name], want)
		}
	}
	if version, _ := client["cliVersion"].(string); version == "" {
		t.Fatal("client.cliVersion is empty")
	}
	if len(client) != len(wantClient)+1 {
		t.Fatalf("client carries other fields: %v", client)
	}
	device := open["device"].(map[string]any)
	if device["name"] != "Test Machine" || device["keyKind"] != "software" {
		t.Fatalf("device = %v", device)
	}
	stored, err := deviceKeyStore().Load()
	if err != nil || stored.PublicKeyHex() != device["publicKey"] {
		t.Fatalf("the device key sent is not the one stored: %v", err)
	}

	// What the person reads. The link carries the session key's hash, never
	// the 1216-byte key itself.
	linkKeyHex := relayLinkKey(t, sessionKeyHex)
	linkKey, _ := hex.DecodeString(linkKeyHex)
	if len(linkKeyHex) != 64 || strings.Contains(stderr, sessionKeyHex) {
		t.Fatalf("the link key is %d characters, or the session key was printed", len(linkKeyHex))
	}
	wantErr := "Using PHASE_HOST environment variable: " + console.server.URL + "\n" +
		"Approve this login in your browser:\n" +
		"\n" +
		"  " + console.server.URL + "/webauth/v2/" + relaySessionID + "/" + linkKeyHex + "\n" +
		"\n" +
		"Verification code: " + webAuthVerificationCode(relaySessionID, linkKey) + "\n" +
		"Device: Test Machine (Test Book, Test Chip, TestOS 1.2.3), DPoP available ✅\n" +
		"\n" +
		"Open the link on any device. Waiting for approval.\n" +
		// Whoever had the link could approve it, so the terminal says whose
		// login came back.
		"Logged in to Example Org as ada@example.invalid with a personal access token.\n"
	if stderr != wantErr {
		t.Fatalf("stderr:\n%s\nwant:\n%s", stderr, wantErr)
	}
	wantOut := "✅ Authentication successful.\n"
	if stdout != wantOut {
		t.Fatalf("stdout:\n%s\nwant:\n%s", stdout, wantOut)
	}
	neverPrinted(t, stdout+stderr, relayUserToken, strings.Repeat("1a", 32), relayPollSecret)

	// The login is stored the way the other flows store one: the token in
	// the keystore, the rest in the config file.
	login := savedLogin(t, relayUserID)
	if login.Host != console.server.URL || login.Email != "ada@example.invalid" || login.Token != "" ||
		login.OrganizationName == nil || *login.OrganizationName != "Example Org" || login.IsAgentPrincipal() {
		t.Fatalf("saved login = %+v", login)
	}
	if token, err := keyring.GetCredentials(); err != nil || token != relayUserToken {
		t.Fatalf("the token is not in the keystore: %v", err)
	}
	if data, _ := os.ReadFile(config.ConfigFilePath); strings.Contains(string(data), strings.Repeat("1a", 32)) {
		t.Fatal("the token was written to the config file")
	}

	// It polled at the Console's interval and never waited longer.
	waits, _ := clock.waited()
	if len(waits) != 3 || waits[0] != 2*time.Second || waits[1] != 2*time.Second || waits[2] != 2*time.Second {
		t.Fatalf("waits = %v", waits)
	}
	// Signing is off in a test unless it turns it on: nothing was signed.
	for _, check := range checks {
		if check.Get(dpop.HeaderName) != "" {
			t.Fatal("a request was signed with signing off")
		}
	}
}

func TestRelayedLoginSendsWhatTheFlagsAskFor(t *testing.T) {
	console := newRelayConsole(t)
	console.token, console.email = relayServiceToken, ""
	console.payloadExtras = map[string]any{"pinned": false, "lifetime": int64(0)}
	isolateLogin(t, console.server.URL)

	stdout, stderr, err := runPhaseCommand(t, "", "auth", "--token-type", "service-account", "--token-name", "  ci-prod-api  ", "--token-lifetime", "30d")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	opens, _, completes, _, _ := console.snapshot()
	if len(opens) != 1 || completes != 1 {
		t.Fatalf("%d opens, %d completes", len(opens), completes)
	}
	open := opens[0]
	if open["requestedType"] != "service_account" || open["tokenName"] != "ci-prod-api" || open["requestedLifetime"] != float64(2592000) {
		t.Fatalf("open request = type %v, name %v, lifetime %v", open["requestedType"], open["tokenName"], open["requestedLifetime"])
	}
	if stdout != "✅ Authentication successful.\n" {
		t.Fatalf("stdout = %q", stdout)
	}
	login := savedLogin(t, relayServiceID)
	if login.Email != "" || login.Host != console.server.URL || login.IsAgentPrincipal() {
		t.Fatalf("saved login = %+v", login)
	}
	if token, err := keyring.GetCredentials(); err != nil || token != relayServiceToken {
		t.Fatalf("the token is not in the keystore: %v", err)
	}
	neverPrinted(t, stdout+stderr, relayServiceToken, relayPollSecret)
}

func TestRelayedLoginTokenTypes(t *testing.T) {
	for flag, want := range map[string]string{"personal": "personal", "service-account": "service_account", "agent": "agent", "Personal": "personal"} {
		cmd := &cobra.Command{}
		cmd.Flags().String("token-type", "", "")
		cmd.Flags().String("token-name", "", "")
		cmd.Flags().String("token-lifetime", "", "")
		if err := cmd.Flags().Set("token-type", flag); err != nil {
			t.Fatal(err)
		}
		request, err := webAuthRequestFromFlags(cmd)
		if err != nil || request.RequestedType != want {
			t.Fatalf("--token-type %s: requestedType = %q, err = %v", flag, request.RequestedType, err)
		}
	}
}

func TestRelayedLoginLifetimes(t *testing.T) {
	for flag, want := range map[string]int64{
		"": 0, "60s": 60, "1m": 60, "12h": 43200, "30d": 2592000, "2w": 1209600, "3650d": 315360000, " 7D ": 604800,
	} {
		cmd := &cobra.Command{}
		cmd.Flags().String("token-type", "", "")
		cmd.Flags().String("token-name", "", "")
		cmd.Flags().String("token-lifetime", "", "")
		if err := cmd.Flags().Set("token-lifetime", flag); err != nil {
			t.Fatal(err)
		}
		request, err := webAuthRequestFromFlags(cmd)
		if err != nil || request.RequestedLifetime != want {
			t.Fatalf("--token-lifetime %q: requestedLifetime = %d, err = %v", flag, request.RequestedLifetime, err)
		}
		// A lifetime that was not asked for is left out of the request.
		body, _ := json.Marshal(request)
		if (want == 0) == strings.Contains(string(body), "requestedLifetime") {
			t.Fatalf("--token-lifetime %q: body = %s", flag, body)
		}
	}
}

// A flag the Console would refuse is refused before anything is sent.
func TestRelayedLoginRefusesBadFlagsBeforeAskingTheConsole(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"an unknown kind of token":   {[]string{"--token-type", "robot"}, "expected personal, service-account or agent"},
		"the Console's own spelling": {[]string{"--token-type", "service_account"}, "expected personal, service-account or agent"},
		"a name of 65 characters":    {[]string{"--token-name", strings.Repeat("n", 65)}, "at most 64 characters"},
		"a lifetime with no unit":    {[]string{"--token-lifetime", "7"}, "invalid token lifetime"},
		"a lifetime in years":        {[]string{"--token-lifetime", "1y"}, "invalid token lifetime"},
		"a lifetime under a minute":  {[]string{"--token-lifetime", "59s"}, "between 1 minute and 10 years"},
		"a lifetime of nothing":      {[]string{"--token-lifetime", "0d"}, "between 1 minute and 10 years"},
		"a lifetime over ten years":  {[]string{"--token-lifetime", "3651d"}, "between 1 minute and 10 years"},
		"a lifetime that overflows":  {[]string{"--token-lifetime", "99999999999999999w"}, "invalid token lifetime"},
		"a negative lifetime":        {[]string{"--token-lifetime", "-7d"}, "invalid token lifetime"},
	} {
		_, stderr, err := runPhaseCommand(t, "", append([]string{"auth"}, test.args...)...)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: err = %v\n%s", name, err, stderr)
		}
	}
	if opens, _, _, _, _ := console.snapshot(); len(opens) != 0 {
		t.Fatalf("the Console was asked %d times", len(opens))
	}
	noLoginSaved(t)
	// A name of exactly 64 characters, in any script, is taken.
	name := strings.Repeat("名", 64)
	if _, stderr, err := runPhaseCommand(t, "", "auth", "--token-name", name); err != nil {
		t.Fatalf("a 64-character name: %v\n%s", err, stderr)
	}
	if opens, _, _, _, _ := console.snapshot(); len(opens) != 1 || opens[0]["tokenName"] != name {
		t.Fatalf("the name was not sent as given")
	}
}

func TestRelayedLoginStoresAnAgentTokenTheWayTokenModeDoes(t *testing.T) {
	console := newRelayConsole(t)
	console.token, console.email = agentTestToken(), ""
	console.payloadExtras = map[string]any{"pinned": false, "lifetime": int64(86400)}
	isolateLogin(t, console.server.URL)

	stdout, stderr, err := runPhaseCommand(t, "", "auth", "--token-type", "agent")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	opens, _, completes, _, _ := console.snapshot()
	if len(opens) != 1 || opens[0]["requestedType"] != "agent" || completes != 1 {
		t.Fatalf("opens = %d, completes = %d", len(opens), completes)
	}
	if !strings.Contains(stdout, "✅ AI Agent authentication successful: orders Agent / orders (an organisation).") ||
		strings.Contains(stdout, "expires") {
		t.Fatalf("stdout = %q", stdout)
	}
	accountID := agentLocalAccountID(agentTestLookup)
	login := savedLogin(t, accountID)
	if !login.IsAgentPrincipal() || login.PrincipalID != "agent-orders" || login.WorkflowID != "workflow-orders" || login.Token != "" {
		t.Fatalf("saved login = %+v", login)
	}
	if token, err := gokeyring.Get("phase-cli-user-"+accountID, "pss"); err != nil || token != agentTestToken() {
		t.Fatalf("the Agent token is not in the keystore: %v", err)
	}
	neverPrinted(t, stdout+stderr, agentTestToken(), agentTestLookup, relayPollSecret)
}

func TestRelayedLoginDenied(t *testing.T) {
	console := newRelayConsole(t)
	console.final = "denied"
	console.pollAnswers = []relayAnswer{{status: 200, body: `{"status":"pending","wrappedPayload":null}`}}
	isolateLogin(t, console.server.URL)

	stdout, _, err := runPhaseCommand(t, "", "auth")
	if err == nil || err.Error() != "This login was denied in the Console." {
		t.Fatalf("err = %v", err)
	}
	// Execute turns any error into a non-zero exit; this one has no code of
	// its own that would make it zero.
	if code, ok := phaseCLIExitCode(err); ok && code == 0 {
		t.Fatalf("a denied login would exit %d", code)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q", stdout)
	}
	if _, polls, completes, _, _ := console.snapshot(); polls != 2 || completes != 0 {
		t.Fatalf("%d polls, %d completes", polls, completes)
	}
	noLoginSaved(t)
}

func TestRelayedLoginExpired(t *testing.T) {
	// The Console says the request is gone.
	console := newRelayConsole(t)
	console.final = "expired"
	isolateLogin(t, console.server.URL)
	stdout, _, err := runPhaseCommand(t, "", "auth")
	if err == nil || err.Error() != "This login request has expired. Run phase auth again." {
		t.Fatalf("err = %v", err)
	}
	if _, polls, completes, _, _ := console.snapshot(); polls != 1 || completes != 0 || stdout != "" {
		t.Fatalf("%d polls, %d completes, stdout %q", polls, completes, stdout)
	}
	noLoginSaved(t)

	// Nobody answers: the CLI stops when the request's life is over, by the
	// life the Console stated, and not a poll later.
	waiting := newRelayConsole(t)
	waiting.final, waiting.life = "pending", 90*time.Second
	clock := isolateLogin(t, waiting.server.URL)
	_, _, err = runPhaseCommand(t, "", "auth")
	if err == nil || err.Error() != "This login request has expired. Run phase auth again." {
		t.Fatalf("err = %v", err)
	}
	_, total := clock.waited()
	if total < 88*time.Second || total > 92*time.Second {
		t.Fatalf("waited %s for a request that lives 90 seconds", total)
	}
	if _, polls, _, _, _ := waiting.snapshot(); polls < 43 || polls > 46 {
		t.Fatalf("%d polls in 90 seconds at one every 2", polls)
	}
	noLoginSaved(t)
}

func TestRelayedLoginWaitsForABusyConsoleWhenOpening(t *testing.T) {
	console := newRelayConsole(t)
	console.openAnswers = []relayAnswer{
		{status: 429, header: map[string]string{"Retry-After": "12"}, body: `{"detail":"Request was throttled."}`},
		{status: 429, header: map[string]string{"Retry-After": "45"}},
		{status: 429},
		{status: 429, header: map[string]string{"Retry-After": "1"}},
	}
	clock := isolateLogin(t, console.server.URL)

	stdout, stderr, err := runPhaseCommand(t, "", "auth")
	if err != nil {
		t.Fatalf("a busy Console failed the login: %v\n%s", err, stderr)
	}
	// One line for each wait, with the seconds the CLI really waits: what
	// the Console asked for, 30 at most, 5 when it did not say.
	want := "The Phase API is busy, trying again in 12 seconds\n" +
		"The Phase API is busy, trying again in 30 seconds\n" +
		"The Phase API is busy, trying again in 5 seconds\n" +
		"The Phase API is busy, trying again in 1 second\n" +
		"Approve this login in your browser:\n"
	if !strings.Contains(stderr, want) {
		t.Fatalf("stderr:\n%s", stderr)
	}
	waits, _ := clock.waited()
	if len(waits) < 4 || waits[0] != 12*time.Second || waits[1] != 30*time.Second || waits[2] != 5*time.Second || waits[3] != time.Second {
		t.Fatalf("waits = %v", waits)
	}
	if opens, _, _, _, _ := console.snapshot(); len(opens) != 5 {
		t.Fatalf("%d open requests, want 5", len(opens))
	}
	// Every try sent the same request: one session key, one device key.
	opens, _, _, _, _ := console.snapshot()
	for _, open := range opens[1:] {
		if open["publicKey"] != opens[0]["publicKey"] {
			t.Fatal("a retry opened with another session key")
		}
	}
	if !strings.HasPrefix(stdout, "✅ Authentication successful.\n") {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestRelayedLoginGivesUpOnAConsoleBusyForTwoMinutes(t *testing.T) {
	console := newRelayConsole(t)
	for range 20 {
		console.openAnswers = append(console.openAnswers, relayAnswer{status: 429, header: map[string]string{"Retry-After": "25"}})
	}
	clock := isolateLogin(t, console.server.URL)
	_, stderr, err := runPhaseCommand(t, "", "auth")
	if err == nil || err.Error() != "The Phase API is still busy. Run phase auth again in a few minutes." {
		t.Fatalf("err = %v", err)
	}
	// Four waits of 25 seconds fit in two minutes; a fifth would not.
	waits, total := clock.waited()
	if len(waits) != 4 || total != 100*time.Second {
		t.Fatalf("waits = %v", waits)
	}
	if strings.Count(stderr, "The Phase API is busy, trying again in 25 seconds\n") != 4 {
		t.Fatalf("stderr:\n%s", stderr)
	}
	if opens, _, _, _, _ := console.snapshot(); len(opens) != 5 {
		t.Fatalf("%d open requests", len(opens))
	}
	noLoginSaved(t)
}

func TestRelayedLoginWaitsForABusyConsoleWhilePolling(t *testing.T) {
	console := newRelayConsole(t)
	console.pollAnswers = []relayAnswer{
		{status: 200, body: `{"status":"pending","wrappedPayload":null}`},
		{status: 429, header: map[string]string{"Retry-After": "7"}},
		{status: 429},
		{status: 200, body: `{"status":"pending","wrappedPayload":null}`},
	}
	clock := isolateLogin(t, console.server.URL)
	stdout, stderr, err := runPhaseCommand(t, "", "auth")
	if err != nil {
		t.Fatalf("a busy Console failed the login: %v\n%s", err, stderr)
	}
	// The wait after the 429 is the one the Console asked for; with none
	// stated the CLI keeps its own pace.
	waits, _ := clock.waited()
	want := []time.Duration{2 * time.Second, 2 * time.Second, 7 * time.Second, 2 * time.Second, 2 * time.Second}
	if fmt.Sprint(waits) != fmt.Sprint(want) {
		t.Fatalf("waits = %v, want %v", waits, want)
	}
	if strings.Contains(stderr, "busy") {
		t.Fatalf("a busy poll was reported:\n%s", stderr)
	}
	if !strings.HasPrefix(stdout, "✅ Authentication successful.\n") {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestRelayedLoginPollsThroughTrouble(t *testing.T) {
	console := newRelayConsole(t)
	console.pollAnswers = []relayAnswer{
		{status: 500, body: `oops`},
		{status: 502},
		{status: 200, body: `not json`},
		{status: 200, body: `{"status":"something new","wrappedPayload":null}`},
		{status: 200, body: `{"status":"complete","wrappedPayload":null}`},
		{status: 200, body: `{"status":"complete","wrappedPayload":""}`},
	}
	isolateLogin(t, console.server.URL)
	stdout, stderr, err := runPhaseCommand(t, "", "auth")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	if _, polls, completes, _, _ := console.snapshot(); polls != 7 || completes != 1 {
		t.Fatalf("%d polls, %d completes", polls, completes)
	}
	if !strings.HasPrefix(stdout, "✅ Authentication successful.\n") {
		t.Fatalf("stdout = %q", stdout)
	}
}

// A Console that stops answering is waited for, and the person waiting is
// told once. If it never comes back, the end is not called an expired
// request: the person may well have approved it.
func TestRelayedLoginSaysWhenTheConsoleStopsAnswering(t *testing.T) {
	notAnswering := func(host string) string {
		return "\nThe Console at " + host + " is not answering. Still trying.\n"
	}
	console := newRelayConsole(t)
	for range 7 {
		console.pollAnswers = append(console.pollAnswers, relayAnswer{status: 503, body: `<html>unavailable</html>`})
	}
	isolateLogin(t, console.server.URL)
	_, stderr, err := runPhaseCommand(t, "", "auth")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	if strings.Count(stderr, notAnswering(console.server.URL)) != 1 {
		t.Fatalf("stderr:\n%s", stderr)
	}

	// A few polls that fail are not worth a line.
	console = newRelayConsole(t)
	console.pollAnswers = []relayAnswer{{status: 503}, {status: 200, body: `a sign-in page`}, {status: 401}, {status: 502}}
	isolateLogin(t, console.server.URL)
	if _, stderr, err := runPhaseCommand(t, "", "auth"); err != nil || strings.Contains(stderr, "is not answering") {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}

	console = newRelayConsole(t)
	for range 400 {
		console.pollAnswers = append(console.pollAnswers, relayAnswer{status: 502})
	}
	isolateLogin(t, console.server.URL)
	_, stderr, err = runPhaseCommand(t, "", "auth")
	if err == nil || err.Error() != "The Console at "+console.server.URL+" stopped answering before this login finished. Run phase auth again." {
		t.Fatalf("err = %v", err)
	}
	if strings.Count(stderr, notAnswering(console.server.URL)) != 1 {
		t.Fatalf("stderr:\n%s", stderr)
	}
	noLoginSaved(t)
}

// A login an AI tool starts is for the tool: the approval page opens on an
// Agent token, and is told which tool asked. When the person approving picks
// another kind, the terminal says so.
func TestRelayedLoginStartedByAnAIToolAsksForAnAgentToken(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	// Found by its process, as when the tool's marker is not in the
	// environment: that name is the one the tool's program goes by.
	startedByForTest(t, "claude")
	_, stderr, err := runPhaseCommand(t, "", "auth")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	opens, _, _, _, _ := console.snapshot()
	if opens[0]["requestedType"] != "agent" {
		t.Fatalf("requestedType = %v", opens[0]["requestedType"])
	}
	if client := opens[0]["client"].(map[string]any); client["aiTool"] != "claude-code" {
		t.Fatalf("aiTool = %v", client["aiTool"])
	}
	// The fake Console's page made a personal access token all the same.
	if !strings.Contains(stderr, "This login asked for an Agent token. Whoever approved it chose a personal access token.\n") {
		t.Fatalf("stderr:\n%s", stderr)
	}

	// A flag still decides, and a login that got what it asked for says
	// nothing more.
	if _, stderr, err = runPhaseCommand(t, "", "auth", "--token-type", "personal"); err != nil {
		t.Fatalf("auth --token-type personal: %v\n%s", err, stderr)
	}
	opens, _, _, _, _ = console.snapshot()
	if opens[1]["requestedType"] != "personal" || strings.Contains(stderr, "This login asked for") {
		t.Fatalf("requestedType = %v, stderr:\n%s", opens[1]["requestedType"], stderr)
	}

	// A person's login leaves the kind to the approval page, as before.
	startedByForTest(t, "")
	if _, stderr, err = runPhaseCommand(t, "", "auth"); err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	opens, _, _, _, _ = console.snapshot()
	if _, asked := opens[2]["requestedType"]; asked || strings.Contains(stderr, "This login asked for") {
		t.Fatalf("a person's login asked for %v, stderr:\n%s", opens[2]["requestedType"], stderr)
	}
}

func TestRelayedLoginRefusesAPayloadItCannotUse(t *testing.T) {
	other, err := xwing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherKey := hex.EncodeToString(other.PublicKey())
	sealedElsewhere := relaySeal(t, relayUserToken, otherKey, relaySessionID, "pss")
	// How the login before this one was sealed: to an X25519 key.
	earlier, err := crypto.RandomKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sealedTheEarlierWay, _ := crypto.EncryptAsymmetric(relayUserToken, hex.EncodeToString(earlier.PublicKey[:]))
	// The right key, the wrong purpose. Each is made once the CLI has opened
	// its request, from the key it sent.
	sealedAs := func(sessionID, field string) func(*relayConsole) {
		return func(c *relayConsole) {
			c.wrappedFor = func(sessionKeyHex string) string {
				return `{"pss":"` + relaySeal(c.t, relayUserToken, sessionKeyHex, sessionID, field) + `"}`
			}
		}
	}
	// The host the CLI opened its request on only passed it along to another
	// Console, where the person approved: that Console's page sealed the
	// token for itself, so the CLI does not open it and sends it nowhere.
	sealedOnAnotherConsole := func(c *relayConsole) {
		c.wrappedFor = func(sessionKeyHex string) string {
			return `{"pss":"` + relaySealOn(c.t, "console.example.net", relayUserToken, sessionKeyHex, relaySessionID, "pss") + `"}`
		}
	}
	for name, test := range map[string]struct {
		prepare func(*relayConsole)
		want    string
	}{
		"sealed on another Console":        {sealedOnAnotherConsole, "was not sealed for this login"},
		"sealed to another key":            {func(c *relayConsole) { c.sealTo = otherKey }, "was not sealed for this login"},
		"a token never sealed":             {func(c *relayConsole) { c.wrapped = `{"pss":"` + relayUserToken + `"}` }, "was not sealed for this login"},
		"another login's blob":             {func(c *relayConsole) { c.wrapped = `{"pss":"` + sealedElsewhere + `"}` }, "was not sealed for this login"},
		"sealed the earlier way":           {func(c *relayConsole) { c.wrapped = `{"pss":"` + sealedTheEarlierWay + `"}` }, "was not sealed for this login"},
		"sealed for another login request": {sealedAs("Aa1bB2cC3dD4eE5fF6gG7h", "pss"), "was not sealed for this login"},
		"sealed as the email":              {sealedAs(relaySessionID, "email"), "was not sealed for this login"},
		"no token in it":                   {func(c *relayConsole) { c.wrapped = `{"email":"ph:v1:aa:bb"}` }, "could not be read"},
		"not JSON":                         {func(c *relayConsole) { c.wrapped = `pss=ph:v1:aa:bb` }, "could not be read"},
		"far too large":                    {func(c *relayConsole) { c.wrapped = `{"pss":"` + strings.Repeat("a", 20<<10) + `"}` }, "could not be read"},
		"not a Phase token":                {func(c *relayConsole) { c.token = "ghp_notaphasetokenatall0000000000000000" }, "is not a Phase token"},
		"a token the Console does not know": {func(c *relayConsole) {
			c.token = "pss_user:v1:" + strings.Repeat("9f", 32) + ":" + strings.Repeat("2b", 32) + ":" + strings.Repeat("3c", 32) + ":" + strings.Repeat("4d", 32)
		}, "invalid Phase credentials"},
	} {
		console := newRelayConsole(t)
		test.prepare(console)
		isolateLogin(t, console.server.URL)
		stdout, stderr, err := runPhaseCommand(t, "", "auth")
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if strings.Contains(stdout, "successful") {
			t.Fatalf("%s: stdout = %q", name, stdout)
		}
		noLoginSaved(t)
		// The blob is no use to anyone now: the Console is told to delete it.
		if _, _, completes, _, _ := console.snapshot(); completes != 1 {
			t.Fatalf("%s: %d completes", name, completes)
		}
		neverPrinted(t, stdout+stderr+err.Error(), relayUserToken, "ghp_notaphasetokenatall0000000000000000", strings.Repeat("9f", 32), relayPollSecret)
	}
}

func TestRelayedLoginReportsAConsoleThatRefusesToOpen(t *testing.T) {
	for name, test := range map[string]struct {
		answer relayAnswer
		want   string
	}{
		"a refused request":     {relayAnswer{status: 400, body: `{"detail":"The device signature is not valid."}`}, "the Console did not open a login request (HTTP 400): The device signature is not valid."},
		"no cache":              {relayAnswer{status: 503, body: `<html>unavailable</html>`}, "the Console did not open a login request (HTTP 503)"},
		"a redirect":            {relayAnswer{status: 301, header: map[string]string{"Location": "https://elsewhere.invalid/service/webauth/v2/"}}, "the Console did not open a login request (HTTP 301)"},
		"an answer with no id":  {relayAnswer{status: 201, body: `{"pollSecret":"` + relayPollSecret + `"}`}, "could not be read"},
		"an id that is a path":  {relayAnswer{status: 201, body: `{"sessionId":"../../service/secrets","pollSecret":"` + relayPollSecret + `"}`}, "could not be read"},
		"a secret of odd shape": {relayAnswer{status: 201, body: `{"sessionId":"` + relaySessionID + `","pollSecret":"short"}`}, "could not be read"},
	} {
		console := newRelayConsole(t)
		console.openAnswers = []relayAnswer{test.answer}
		isolateLogin(t, console.server.URL)
		_, stderr, err := runPhaseCommand(t, "", "auth")
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if _, polls, _, _, _ := console.snapshot(); polls != 0 {
			t.Fatalf("%s: polled %d times", name, polls)
		}
		if strings.Contains(stderr, "Approve this login") {
			t.Fatalf("%s: a link was printed:\n%s", name, stderr)
		}
		noLoginSaved(t)
	}

	// A Console that cannot be reached at all.
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	isolateLogin(t, closed.URL)
	if _, _, err := runPhaseCommand(t, "", "auth"); err == nil || !strings.Contains(err.Error(), "could not reach the Console at "+closed.URL) {
		t.Fatalf("an unreachable Console: err = %v", err)
	}
}

// The poll secret goes to the Console that issued it and nowhere a redirect
// points.
func TestRelayedLoginNeverFollowsARedirectWithItsSecret(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer other.Close()
	console := newRelayConsole(t)
	console.pollAnswers = []relayAnswer{
		{status: 302, header: map[string]string{"Location": other.URL + "/service/webauth/v2/" + relaySessionID + "/"}},
		{status: 307, header: map[string]string{"Location": other.URL + "/service/webauth/v2/" + relaySessionID + "/"}},
	}
	isolateLogin(t, console.server.URL)
	if _, stderr, err := runPhaseCommand(t, "", "auth"); err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	if elsewhere != 0 {
		t.Fatalf("%d requests followed a redirect to another server", elsewhere)
	}
}

func TestRelayedLoginReusesTheDeviceKey(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	for range 2 {
		if _, stderr, err := runPhaseCommand(t, "", "auth"); err != nil {
			t.Fatalf("auth: %v\n%s", err, stderr)
		}
	}
	opens, _, _, _, _ := console.snapshot()
	first, second := opens[0]["device"].(map[string]any), opens[1]["device"].(map[string]any)
	if first["publicKey"] != second["publicKey"] {
		t.Fatal("the second login made another device key")
	}
	if opens[0]["publicKey"] == opens[1]["publicKey"] {
		t.Fatal("two logins used one session key")
	}
	if first["signature"] == second["signature"] {
		t.Fatal("two logins carried one binding signature")
	}
	// The key is in the keystore under its own name, like the proxy CA key,
	// and the file says so without holding it.
	if _, err := gokeyring.Get("phase-cli-device-key", "private-key-v1"); err != nil {
		t.Fatalf("the device key is not in the keystore: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(config.PhaseSecretsDir, "device-key.json"))
	if err != nil || !strings.Contains(string(data), `"storage": "keyring"`) || strings.Contains(string(data), `"secret"`) {
		t.Fatalf("device-key.json: %v", err)
	}
}

func TestRelayedLoginKeepsTheDeviceKeyInAFileWithInsecureStorage(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	if _, stderr, err := runPhaseCommand(t, "", "auth", "--insecure-storage"); err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	path := filepath.Join(config.PhaseSecretsDir, "device-key.json")
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), `"storage": "file"`) {
		t.Fatalf("device-key.json: %v", err)
	}
	if info, err := os.Stat(path); err != nil || (info.Mode().Perm() != 0o600 && os.PathSeparator == '/') {
		t.Fatalf("device-key.json mode = %v (%v)", info.Mode().Perm(), err)
	}
	if _, err := gokeyring.Get("phase-cli-device-key", "private-key-v1"); !errors.Is(err, gokeyring.ErrNotFound) {
		t.Fatalf("the device key was put in the keystore: %v", err)
	}

}

// With no keystore the token needs --insecure-storage to be stored in plain
// text. The login says so before it asks anyone to approve: a token made
// for a login that cannot keep it would be left on the Console with nobody
// holding it.
func TestRelayedLoginWithNoKeystoreStopsBeforeAskingTheConsole(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	gokeyring.MockInitWithError(errors.New("no secret service"))
	_, _, err := runPhaseCommand(t, "", "auth")
	if err == nil || !strings.Contains(err.Error(), "the system keystore cannot be reached: no secret service") || !strings.Contains(err.Error(), "--insecure-storage") {
		t.Fatalf("err = %v", err)
	}
	if opens, polls, _, _, _ := console.snapshot(); len(opens) != 0 || polls != 0 {
		t.Fatalf("the Console was asked: %d opens, %d polls", len(opens), polls)
	}
	if _, err := os.Stat(filepath.Join(config.PhaseSecretsDir, "device-key.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a device key was made for a login that never started: %v", err)
	}

	// With the flag, the login goes through and both are kept in files.
	if _, stderr, err := runPhaseCommand(t, "", "auth", "--insecure-storage"); err != nil {
		t.Fatalf("auth --insecure-storage: %v\n%s", err, stderr)
	}
	if login := savedLogin(t, relayUserID); login.Token != relayUserToken {
		t.Fatal("the token is not in the config file")
	}
	if data, err := os.ReadFile(filepath.Join(config.PhaseSecretsDir, "device-key.json")); err != nil || !strings.Contains(string(data), `"storage": "file"`) {
		t.Fatalf("device-key.json with no keystore: %v", err)
	}
}

func TestRelayedLoginGoesOnWithoutADeviceKey(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	// A store that can keep nothing.
	deviceKeyStore = func() devicekey.Store { return devicekey.Store{} }
	stdout, stderr, err := runPhaseCommand(t, "", "auth")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	opens, _, _, _, _ := console.snapshot()
	if _, offered := opens[0]["device"]; offered {
		t.Fatal("a device was offered with no key")
	}
	if !strings.Contains(stderr, "Could not set up a device key (") || !strings.Contains(stderr, "so the new token cannot be pinned to this device.\n") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	if !strings.Contains(stderr, "Device: Test Machine (Test Book, Test Chip, TestOS 1.2.3), DPoP not available\n") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	if !strings.HasPrefix(stdout, "✅ Authentication successful.\n") {
		t.Fatalf("stdout = %q", stdout)
	}
}

// With no terminal nobody is asked anything and no browser is opened; with
// one, Enter opens the link.
func TestRelayedLoginOpensABrowserOnlyForAPersonAtATerminal(t *testing.T) {
	opened := make(chan string, 4)
	originalBrowser, originalTerminal := webAuthOpenBrowser, stdinIsTerminal
	webAuthOpenBrowser = func(link string) error { opened <- link; return nil }
	t.Cleanup(func() { webAuthOpenBrowser, stdinIsTerminal = originalBrowser, originalTerminal })

	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	stdinIsTerminal = func() bool { return false }
	_, stderr, err := runPhaseCommand(t, "\n", "auth")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	if strings.Contains(stderr, "Enter") || !strings.Contains(stderr, "Open the link on any device. Waiting for approval.\n") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	select {
	case link := <-opened:
		t.Fatalf("a browser was opened with no terminal: %s", link)
	case <-time.After(100 * time.Millisecond):
	}

	// A person at a terminal: the login waits for approval until Enter has
	// opened the link.
	interactive := newRelayConsole(t)
	interactive.final = "pending"
	isolateLogin(t, interactive.server.URL)
	stdinIsTerminal = func() bool { return true }
	approved := make(chan struct{})
	originalSleep := webAuthSleep
	webAuthSleep = func(ctx context.Context, wait time.Duration) error {
		<-approved
		return originalSleep(ctx, wait)
	}
	t.Cleanup(func() { webAuthSleep = originalSleep })
	var link string
	go func() {
		link = <-opened
		interactive.mu.Lock()
		interactive.final = "complete"
		interactive.mu.Unlock()
		close(approved)
	}()
	_, stderr, err = runPhaseCommand(t, "\n", "auth")
	if err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "Press Enter to open the link here, or open it on any device.\n") || strings.Contains(stderr, "Waiting for approval.") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	opens, _, _, _, _ := interactive.snapshot()
	if want := interactive.server.URL + "/webauth/v2/" + relaySessionID + "/" + relayLinkKey(t, opens[0]["publicKey"].(string)); link != want {
		t.Fatalf("the browser was opened at %q, want %q", link, want)
	}
}

// With no terminal and no PHASE_HOST the login is for Phase Cloud, and says
// so. The host is only read here: nothing is sent.
func TestAuthHostWithNoTerminalIsPhaseCloudAndSaysSo(t *testing.T) {
	isolateLogin(t, "")
	originalTerminal := stdinIsTerminal
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { stdinIsTerminal = originalTerminal })
	startedByForTest(t, "")
	t.Setenv("PHASE_HOST", "")
	var said bytes.Buffer
	host, err := authHost("webauth", &said)
	if err != nil || host != "https://console.phase.dev" {
		t.Fatalf("host = %q, err = %v", host, err)
	}
	if said.String() != "No terminal to ask in, so this login is for Phase Cloud (https://console.phase.dev). Set PHASE_HOST to log in to a self-hosted Console.\n" {
		t.Fatalf("said %q", said.String())
	}
	said.Reset()
	t.Setenv("PHASE_HOST", "https://phase.example.invalid")
	host, err = authHost("webauth", &said)
	if err != nil || host != "https://phase.example.invalid" || said.String() != "Using PHASE_HOST environment variable: https://phase.example.invalid\n" {
		t.Fatalf("host = %q, said %q, err = %v", host, said.String(), err)
	}
}

// An AI tool cannot work the instance menu, even when it runs the login in a
// terminal of its own: the login is for Phase Cloud, unless PHASE_HOST says
// otherwise.
func TestAuthHostStartedByAnAIToolAsksNothing(t *testing.T) {
	isolateLogin(t, "")
	originalTerminal := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal = originalTerminal })
	startedByForTest(t, "claude")
	t.Setenv("PHASE_HOST", "")
	var said bytes.Buffer
	host, err := authHost("webauth", &said)
	if err != nil || host != "https://console.phase.dev" {
		t.Fatalf("host = %q, err = %v", host, err)
	}
	if said.String() != "Started by Claude Code, so this login is for Phase Cloud (https://console.phase.dev). Set PHASE_HOST to log in to a self-hosted Console.\n" {
		t.Fatalf("said %q", said.String())
	}
}

// A login that ran out in an AI session is renewed with a bare phase auth.
// It must reach the Console the saved login is on, not Phase Cloud, where
// the person may have another account that would become the default.
func TestAuthHostWithNoOneToAskIsTheSavedLoginsConsole(t *testing.T) {
	isolateLogin(t, "")
	selfHosted := "https://phase.example.invalid"
	if err := config.AddUser(config.UserConfig{Host: selfHosted, ID: relayUserID}); err != nil {
		t.Fatal(err)
	}
	for tool, want := range map[string]string{
		"claude": "Started by Claude Code, so this login is for the saved login's Console (" + selfHosted + "). Set PHASE_HOST to log in to another.\n",
		"":       "No terminal to ask in, so this login is for the saved login's Console (" + selfHosted + "). Set PHASE_HOST to log in to another.\n",
	} {
		startedByForTest(t, tool)
		var said bytes.Buffer
		host, err := authHost("webauth", &said)
		if err != nil || host != selfHosted || said.String() != want {
			t.Fatalf("started by %q: host = %q, said %q, err = %v", tool, host, said.String(), err)
		}
	}
	// PHASE_HOST still decides.
	t.Setenv("PHASE_HOST", "https://other.example.invalid")
	var said bytes.Buffer
	if host, err := authHost("webauth", &said); err != nil || host != "https://other.example.invalid" {
		t.Fatalf("host = %q, err = %v", host, err)
	}
	// A saved Phase Cloud login is Phase Cloud, said as before.
	t.Setenv("PHASE_HOST", "")
	if err := config.AddUser(config.UserConfig{Host: config.PhaseCloudAPIHost, ID: relayUserID}); err != nil {
		t.Fatal(err)
	}
	said.Reset()
	if host, err := authHost("webauth", &said); err != nil || host != config.PhaseCloudAPIHost || !strings.Contains(said.String(), "so this login is for Phase Cloud") {
		t.Fatalf("host = %q, said %q, err = %v", host, said.String(), err)
	}
}

// legacyBrowser plays the Console's earlier page: it reads the link from
// what the CLI prints, seals a token to the key in it and posts it to the
// listener on this machine.
func legacyBrowser(t *testing.T, stderr io.Reader, token, email string, seen *[]string, name *string) {
	scanner := bufio.NewScanner(stderr)
	for scanner.Scan() {
		line := scanner.Text()
		*seen = append(*seen, line)
		index := strings.Index(line, "/webauth/")
		if index < 0 || strings.Contains(line, "/webauth/v2/") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line[index+len("/webauth/"):]))
		if err != nil {
			t.Errorf("the earlier login's link does not decode: %v", err)
			continue
		}
		parts := strings.SplitN(string(raw), "-", 3)
		if len(parts) != 3 {
			t.Errorf("the earlier login's link has %d parts", len(parts))
			continue
		}
		*name = parts[2]
		sealedEmail, _ := crypto.EncryptAsymmetric(email, parts[1])
		sealedToken, _ := crypto.EncryptAsymmetric(token, parts[1])
		body, _ := json.Marshal(map[string]string{"email": sealedEmail, "pss": sealedToken})
		go func() {
			resp, err := http.Post("http://127.0.0.1:"+parts[0]+"/", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Errorf("post to the CLI's listener: %v", err)
				return
			}
			resp.Body.Close()
		}()
	}
}

// runAuthWithLegacyBrowser runs phase auth while a stand-in for the earlier
// page reads its stderr and answers the listener.
func runAuthWithLegacyBrowser(t *testing.T, token, email string, args ...string) (stderrLines []string, tokenName string, err error) {
	t.Helper()
	reader, writer, pipeErr := os.Pipe()
	if pipeErr != nil {
		t.Fatal(pipeErr)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		legacyBrowser(t, reader, token, email, &stderrLines, &tokenName)
	}()
	originalErr, originalOut, originalIn := os.Stderr, os.Stdout, os.Stdin
	devNull, _ := os.Open(os.DevNull)
	discard, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	os.Stderr, os.Stdout, os.Stdin = writer, discard, devNull
	rootCmd.SetArgs(append([]string{"auth"}, args...))
	err = rootCmd.Execute()
	os.Stderr, os.Stdout, os.Stdin = originalErr, originalOut, originalIn
	rootCmd.SetArgs(nil)
	resetCommandFlags(rootCmd)
	_ = writer.Close()
	<-done
	_ = reader.Close()
	_ = devNull.Close()
	_ = discard.Close()
	return stderrLines, tokenName, err
}

func TestOlderConsoleFallsBackToTheListenerLogin(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		console := newRelayConsole(t)
		console.openAnswers = []relayAnswer{{status: status, body: `{"detail":"Not found."}`}}
		isolateLogin(t, console.server.URL)
		opened := make(chan string, 1)
		originalBrowser := webAuthOpenBrowser
		webAuthOpenBrowser = func(link string) error { opened <- link; return nil }
		t.Cleanup(func() { webAuthOpenBrowser = originalBrowser })

		lines, tokenName, err := runAuthWithLegacyBrowser(t, relayUserToken, "ada@example.invalid",
			"--token-name", "laptop", "--token-type", "personal")
		if err != nil {
			t.Fatalf("HTTP %d: the fallback login failed: %v\n%s", status, err, strings.Join(lines, "\n"))
		}
		output := strings.Join(lines, "\n") + "\n"
		for _, want := range []string{
			"Older version of Phase detected. Falling back to legacy webauth (v1). Please ask your administrator to upgrade to a newer version of Phase.\n",
			"  " + console.server.URL + "/webauth/",
			"Open the link in a browser on this machine. Waiting for authentication.\n",
		} {
			if !strings.Contains(output, want) {
				t.Fatalf("HTTP %d: stderr lacks %q:\n%s", status, want, output)
			}
		}
		if strings.Contains(output, "/webauth/v2/") || strings.Contains(output, "Verification code") || strings.Contains(output, "Enter") {
			t.Fatalf("HTTP %d: stderr:\n%s", status, output)
		}
		if tokenName != "laptop" {
			t.Fatalf("HTTP %d: the earlier login asked for the name %q", status, tokenName)
		}
		select {
		case link := <-opened:
			t.Fatalf("HTTP %d: a browser was opened with no terminal: %s", status, link)
		default:
		}
		opens, polls, completes, _, _ := console.snapshot()
		if len(opens) != 1 || polls != 0 || completes != 0 {
			t.Fatalf("HTTP %d: %d opens, %d polls, %d completes", status, len(opens), polls, completes)
		}
		login := savedLogin(t, relayUserID)
		if login.Email != "ada@example.invalid" || login.Host != console.server.URL {
			t.Fatalf("HTTP %d: saved login = %+v", status, login)
		}
		if token, err := keyring.GetCredentials(); err != nil || token != relayUserToken {
			t.Fatalf("HTTP %d: the token is not in the keystore: %v", status, err)
		}
	}
}

// The earlier login makes only a personal access token that never expires.
// Whoever asked for an Agent token, a service account token or a lifetime
// is told, and is not handed that token instead.
func TestOlderConsoleRefusesWhatItsLoginCannotGive(t *testing.T) {
	for name, args := range map[string][]string{
		"an Agent token":          {"--token-type", "agent"},
		"a service account token": {"--token-type", "service-account"},
		"a lifetime":              {"--token-lifetime", "30d"},
	} {
		console := newRelayConsole(t)
		console.openAnswers = []relayAnswer{{status: http.StatusNotFound, body: `{"detail":"Not found."}`}}
		isolateLogin(t, console.server.URL)
		_, stderr, err := runPhaseCommand(t, "", append([]string{"auth"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), "--token-type and --token-lifetime cannot be used with it") {
			t.Fatalf("%s: err = %v", name, err)
		}
		if strings.Contains(stderr, "/webauth/") {
			t.Fatalf("%s: a link was printed:\n%s", name, stderr)
		}
	}
	// An AI tool's login asks for an Agent token without a flag. Nobody
	// asked for that in so many words, so the earlier login still runs.
	console := newRelayConsole(t)
	console.openAnswers = []relayAnswer{{status: http.StatusNotFound, body: `{"detail":"Not found."}`}}
	isolateLogin(t, console.server.URL)
	startedByForTest(t, "claude")
	if lines, _, err := runAuthWithLegacyBrowser(t, relayUserToken, "ada@example.invalid"); err != nil {
		t.Fatalf("a tool's login against an older Console: %v\n%s", err, strings.Join(lines, "\n"))
	}
}

// Once a login has made the device key, the login's own token check and
// every later request with a Phase token carry a proof by that key.
func TestRequestsAreSignedOnceThereIsADeviceKey(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	enableRequestSigning()
	t.Cleanup(func() {
		devicekey.DisableSigning()
		network.SetRequestSigner(nil)
	})

	if _, stderr, err := runPhaseCommand(t, "", "auth"); err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	opens, _, _, _, checks := console.snapshot()
	deviceHex := opens[0]["device"].(map[string]any)["publicKey"].(string)
	point, _ := hex.DecodeString(deviceHex)
	device, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 2 {
		t.Fatalf("%d token checks", len(checks))
	}
	target := console.server.URL + "/service/secrets/tokens/"
	for _, check := range checks {
		verifyRelayProof(t, check, device, "GET", target, strings.Repeat("1a", 32))
	}

	// A later command: a new process would load the key from the store.
	devicekey.EnableSigning(deviceKeyStore())
	client, err := phase.NewPhase(true, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := phase.Auth(client); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, checks = console.snapshot()
	verifyRelayProof(t, checks[len(checks)-1], device, "GET", target, strings.Repeat("1a", 32))

	// The Agent API client and the request client that shares its HTTP
	// client sign through the one wrapper.
	agent, err := agentapi.NewClient(console.server.URL, agentTestToken(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Identity(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, checks = console.snapshot()
	verifyRelayProof(t, checks[len(checks)-1], device, "GET", console.server.URL+"/service/public/v1/agents/identity/", agentTestLookup)

	// Without the key the same requests go out unsigned, and are not failed
	// by the CLI: only the Console decides what an unsigned request is worth.
	if err := deviceKeyStore().Delete(); err != nil {
		t.Fatal(err)
	}
	devicekey.EnableSigning(deviceKeyStore())
	if err := phase.Auth(client); err != nil {
		t.Fatalf("an unsigned request was failed by the CLI: %v", err)
	}
	if _, err := agent.Identity(context.Background()); err != nil {
		t.Fatalf("an unsigned Agent request was failed by the CLI: %v", err)
	}
	_, _, _, _, checks = console.snapshot()
	for _, check := range checks[len(checks)-2:] {
		if check.Get(dpop.HeaderName) != "" {
			t.Fatal("a request was signed with no device key")
		}
	}
}

// verifyRelayProof checks a request's DPoP header the way the Console does:
// one header, ES256, signed by the device key, naming this method, URL and
// token, issued now.
func verifyRelayProof(t *testing.T, header http.Header, device *ecdsa.PublicKey, method, target, token string) {
	t.Helper()
	values := header.Values(dpop.HeaderName)
	if len(values) != 1 || len(values[0]) > 4096 {
		t.Fatalf("%d DPoP headers", len(values))
	}
	parts := strings.Split(values[0], ".")
	if len(parts) != 3 {
		t.Fatalf("the proof has %d parts", len(parts))
	}
	var protected struct {
		Type      string `json:"typ"`
		Algorithm string `json:"alg"`
		Key       struct {
			KeyType, Curve, X, Y string
		} `json:"jwk"`
	}
	rawHeader, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if err := json.Unmarshal(rawHeader, &protected); err != nil {
		t.Fatal(err)
	}
	if protected.Type != "dpop+jwt" || protected.Algorithm != "ES256" {
		t.Fatalf("protected header = %s", rawHeader)
	}
	// The key in the header is the device key, and the signature verifies
	// with the device key itself.
	point, _ := device.Bytes()
	if protected.Key.X != base64.RawURLEncoding.EncodeToString(point[1:33]) || protected.Key.Y != base64.RawURLEncoding.EncodeToString(point[33:]) {
		t.Fatal("the proof names another key than the device key")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != 64 {
		t.Fatalf("signature of %d bytes (%v)", len(signature), err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(device, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("the proof does not verify with the device key")
	}
	var claims struct {
		ID       string `json:"jti"`
		Method   string `json:"htm"`
		URL      string `json:"htu"`
		IssuedAt int64  `json:"iat"`
		Hash     string `json:"ath"`
	}
	rawClaims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		t.Fatal(err)
	}
	tokenHash := sha256.Sum256([]byte(token))
	if claims.Method != method || claims.URL != target || claims.Hash != base64.RawURLEncoding.EncodeToString(tokenHash[:]) {
		t.Fatalf("claims = %s", rawClaims)
	}
	if len(claims.ID) != 22 {
		t.Fatalf("jti = %q", claims.ID)
	}
	if age := time.Now().Unix() - claims.IssuedAt; age < -5 || age > 120 {
		t.Fatalf("iat is %d seconds old", age)
	}
	if words := strings.Fields(header.Get("Authorization")); len(words) != 3 || words[2] != token {
		t.Fatal("the proof's token is not the request's")
	}
}

func TestLogoutPurgeRemovesTheDeviceKey(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	stopped := stopHookRuntimeForLogin
	stopHookRuntimeForLogin = func(context.Context) error { return nil }
	t.Cleanup(func() { stopHookRuntimeForLogin = stopped })
	if _, stderr, err := runPhaseCommand(t, "", "auth"); err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	path := filepath.Join(config.PhaseSecretsDir, "device-key.json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("no device key was made: %v", err)
	}
	if _, stderr, err := runPhaseCommand(t, "", "users", "logout", "--purge"); err != nil {
		t.Fatalf("purge: %v\n%s", err, stderr)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("device-key.json is still there: %v", err)
	}
	if _, err := gokeyring.Get("phase-cli-device-key", "private-key-v1"); !errors.Is(err, gokeyring.ErrNotFound) {
		t.Fatalf("the device key is still in the keystore: %v", err)
	}
	if _, err := deviceKeyStore().Load(); !errors.Is(err, devicekey.ErrNotFound) {
		t.Fatalf("a device key can still be loaded: %v", err)
	}
}

// A purge from a session that cannot reach the keystore says the device key
// stayed in it, and only on a machine that has one there.
func TestLogoutPurgeSaysWhenTheDeviceKeyStayedInTheKeystore(t *testing.T) {
	console := newRelayConsole(t)
	isolateLogin(t, console.server.URL)
	stopped := stopHookRuntimeForLogin
	stopHookRuntimeForLogin = func(context.Context) error { return nil }
	t.Cleanup(func() { stopHookRuntimeForLogin = stopped })
	if _, stderr, err := runPhaseCommand(t, "", "auth"); err != nil {
		t.Fatalf("auth: %v\n%s", err, stderr)
	}
	// This machine made no Phase AI CA: the device key is all the keystore holds.
	aiDirectory := filepath.Join(filepath.Dir(config.PhaseSecretsDir), "ai")
	originalDirectory := hookRuntimeDir
	hookRuntimeDir = func() (string, error) { return aiDirectory, nil }
	t.Cleanup(func() { hookRuntimeDir = originalDirectory })
	gokeyring.MockInitWithError(errors.New("secret service unreachable"))
	_, stderr, err := runPhaseCommand(t, "", "users", "logout", "--purge")
	if err != nil {
		t.Fatalf("purge: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "The system keystore could not be reached, so a device key stored in it was not removed.\n") {
		t.Fatalf("stderr:\n%s", stderr)
	}
}

// The device key signs the time and what the approval page shows about the
// machine, as the open request carries them: changing any of them on the way
// breaks the signature, and the rest of the client stays unsigned.
func TestDeviceOfferSignsWhatTheRequestCarries(t *testing.T) {
	clock := fakeRelayClock(t)
	key, _, err := (devicekey.Store{Directory: t.TempDir()}).LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey := strings.Repeat("ab", xwing.PublicKeySize)
	machine := webAuthClient{Kind: "laptop", OS: "macOS", OSVersion: "27.2.1", Model: "MacBook Pro", Chip: "Apple M3 Max", Hostname: "build"}
	offer, err := webAuthDeviceOffer(key, "", sessionKey, machine)
	if err != nil {
		t.Fatal(err)
	}
	// Without a name the request says "This device", and that is what is signed.
	if offer.Name != "This device" || offer.IssuedAt != clock.now.Unix() || offer.KeyKind != key.Kind() {
		t.Fatalf("offer = %+v", offer)
	}
	check := func(change func(*webAuthOpenRequest)) string {
		device := *offer
		request := webAuthOpenRequest{PublicKey: sessionKey, Client: machine, Device: &device}
		change(&request)
		body, err := encodeWebAuthRequest(request)
		if err != nil {
			t.Fatal(err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatal(err)
		}
		return checkRelayOpenRequest(body, decoded)
	}
	if problem := check(func(*webAuthOpenRequest) {}); problem != "" {
		t.Fatalf("as signed: %s", problem)
	}
	if problem := check(func(r *webAuthOpenRequest) { r.Client.Hostname, r.Client.User = "elsewhere", "someone" }); problem != "" {
		t.Fatalf("with other unsigned details: %s", problem)
	}
	otherKind := map[string]string{"software": "secure_enclave", "secure_enclave": "software"}[key.Kind()]
	for name, change := range map[string]func(*webAuthOpenRequest){
		"name":       func(r *webAuthOpenRequest) { r.Device.Name = "Build server" },
		"time":       func(r *webAuthOpenRequest) { r.Device.IssuedAt++ },
		"key kind":   func(r *webAuthOpenRequest) { r.Device.KeyKind = otherKind },
		"kind":       func(r *webAuthOpenRequest) { r.Client.Kind = "server" },
		"os":         func(r *webAuthOpenRequest) { r.Client.OS = "Linux" },
		"os version": func(r *webAuthOpenRequest) { r.Client.OSVersion = "26.0" },
		"model":      func(r *webAuthOpenRequest) { r.Client.Model = "Mac Studio" },
		"chip":       func(r *webAuthOpenRequest) { r.Client.Chip = "" },
	} {
		if problem := check(change); problem != "device.signature does not verify over the session-binding message" {
			t.Errorf("%s changed after signing: %q", name, problem)
		}
	}
}

// Every value at its longest, in the characters that take the most bytes,
// still makes a request the Console takes.
func TestOpenRequestFitsTheConsolesLimit(t *testing.T) {
	key, _, err := (devicekey.Store{Directory: t.TempDir()}).LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey := strings.Repeat("ab", xwing.PublicKeySize)
	for name, character := range map[string]string{
		"four-byte characters":  "😀",
		"three-byte characters": "名",
		"angle brackets":        "<",
		"ampersands":            "&",
		"quotes":                `"`,
		"backslashes":           `\`,
	} {
		wide := strings.Repeat(character, 200)
		details := deviceinfo.Details{
			Name: deviceinfo.Clean(wide, 64), OS: deviceinfo.Clean(wide, 32), OSVersion: deviceinfo.Clean(wide, 64),
			Arch: deviceinfo.Clean(wide, 16), Kind: deviceinfo.KindContainer, Model: deviceinfo.Clean(wide, 64),
			Chip: deviceinfo.Clean(wide, 64), ModelID: deviceinfo.Clean(wide, 32), Hostname: deviceinfo.Clean(wide, 128),
			User: deviceinfo.Clean(wide, 64), Terminal: deviceinfo.Clean(wide, 32), SSH: true, Container: true, CI: true,
		}
		client := webAuthClientFrom(details)
		client.CLIVersion, client.AITool = deviceinfo.Clean(wide, 32), deviceinfo.Clean(wide, 32)
		offer, err := webAuthDeviceOffer(key, details.Name, sessionKey, client)
		if err != nil {
			t.Fatal(err)
		}
		request := webAuthOpenRequest{
			PublicKey: sessionKey, RequestedType: "service_account", TokenName: deviceinfo.Clean(wide, 64), RequestedLifetime: 315360000,
			Client: client, Device: offer,
		}
		body, err := encodeWebAuthRequest(request)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if problem := checkRelayOpenRequest(body, decoded); problem != "" {
			t.Fatalf("%s: the request breaks the contract: %s (%d bytes)", name, problem, len(body))
		}
		if decoded["tokenName"] != request.TokenName || decoded["client"].(map[string]any)["hostname"] != details.Hostname {
			t.Fatalf("%s: a value changed on the way", name)
		}
	}
}

func TestReadWebAuthOpened(t *testing.T) {
	sent := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	answer := func(expires string, interval int) []byte {
		return []byte(fmt.Sprintf(`{"sessionId":%q,"pollSecret":%q,"expiresAt":%q,"pollInterval":%d}`, relaySessionID, relayPollSecret, expires, interval))
	}
	date := http.Header{"Date": []string{sent.Format(http.TimeFormat)}}
	for name, test := range map[string]struct {
		header   http.Header
		expires  string
		interval int
		life     time.Duration
		pause    time.Duration
	}{
		"ten minutes, as the Console states":   {date, "2026-12-09T10:10:00.123456+00:00", 2, 10*time.Minute + 123456*time.Microsecond, 2 * time.Second},
		"a Z suffix":                           {date, "2026-12-09T10:05:00Z", 3, 5 * time.Minute, 3 * time.Second},
		"another zone":                         {date, "2026-12-09T15:40:00+05:30", 2, 10 * time.Minute, 2 * time.Second},
		"already over":                         {date, "2026-12-09T09:00:00Z", 2, time.Minute, 2 * time.Second},
		"far too long":                         {date, "2027-12-09T10:00:00Z", 2, 15 * time.Minute, 2 * time.Second},
		"an expiry that is not a time":         {date, "soon", 2, 10 * time.Minute, 2 * time.Second},
		"no Date header":                       {http.Header{}, "2026-12-09T10:02:00Z", 2, 10 * time.Minute, 2 * time.Second},
		"an interval of zero":                  {date, "2026-12-09T10:10:00Z", 0, 10 * time.Minute, 2 * time.Second},
		"an interval that would stall the CLI": {date, "2026-12-09T10:10:00Z", 3600, 10 * time.Minute, 2 * time.Second},
		"a negative interval":                  {date, "2026-12-09T10:10:00Z", -5, 10 * time.Minute, 2 * time.Second},
		"the longest interval taken":           {date, "2026-12-09T10:10:00Z", 10, 10 * time.Minute, 10 * time.Second},
	} {
		opened, err := readWebAuthOpened(test.header, answer(test.expires, test.interval))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if opened.life != test.life || opened.interval != test.pause || opened.sessionID != relaySessionID || opened.pollSecret != relayPollSecret {
			t.Errorf("%s: life = %s, interval = %s", name, opened.life, opened.interval)
		}
	}
	for name, body := range map[string]string{
		"not JSON":             `<html>`,
		"an empty object":      `{}`,
		"a short id":           `{"sessionId":"abc","pollSecret":"` + relayPollSecret + `"}`,
		"an id with a slash":   `{"sessionId":"Zk3vN0qXh2s8Jc4LwP1t/g","pollSecret":"` + relayPollSecret + `"}`,
		"an upper-case secret": `{"sessionId":"` + relaySessionID + `","pollSecret":"` + strings.ToUpper(relayPollSecret) + `"}`,
		"a secret with a line": `{"sessionId":"` + relaySessionID + `","pollSecret":"` + relayPollSecret[:62] + `\r\n"}`,
	} {
		if _, err := readWebAuthOpened(date, []byte(body)); err == nil {
			t.Errorf("%s was taken for an open request", name)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"12":                            12 * time.Second,
		"0":                             0,
		" 3 ":                           3 * time.Second,
		"Wed, 09 Dec 2026 10:00:20 GMT": 20 * time.Second,
		"Wed, 09 Dec 2026 09:00:00 GMT": 0,
	} {
		got, stated := retryAfter(http.Header{"Retry-After": []string{value}}, now)
		if !stated || got != want {
			t.Errorf("Retry-After %q = %s, %v; want %s", value, got, stated, want)
		}
	}
	for _, value := range []string{"", "-5", "soon", "1.5"} {
		if got, stated := retryAfter(http.Header{"Retry-After": []string{value}}, now); stated || got != 0 {
			t.Errorf("Retry-After %q = %s, %v; want none", value, got, stated)
		}
	}
	for wait, want := range map[time.Duration]string{
		time.Second: "1 second", 12 * time.Second: "12 seconds", 1500 * time.Millisecond: "2 seconds", 200 * time.Millisecond: "1 second",
	} {
		if got := wholeSeconds(wait); got != want {
			t.Errorf("wholeSeconds(%s) = %q, want %q", wait, got, want)
		}
	}
}

func TestWebAuthDeviceLine(t *testing.T) {
	software, _, err := (devicekey.Store{Directory: t.TempDir()}).LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	full := deviceinfo.Details{Name: "Ada’s MacBook Pro", Model: "MacBook Pro", Chip: "Apple M3 Max", OS: "macOS", OSVersion: "27.2.1"}
	for name, test := range map[string]struct {
		details deviceinfo.Details
		key     *devicekey.Key
		want    string
	}{
		"everything known": {full, software, "Device: Ada’s MacBook Pro (MacBook Pro, Apple M3 Max, macOS 27.2.1), DPoP available ✅"},
		"no key":           {full, nil, "Device: Ada’s MacBook Pro (MacBook Pro, Apple M3 Max, macOS 27.2.1), DPoP not available"},
		"only a system":    {deviceinfo.Details{Name: "build-7", OS: "Alpine Linux", OSVersion: "3.20.3"}, software, "Device: build-7 (Alpine Linux 3.20.3), DPoP available ✅"},
		"nothing known":    {deviceinfo.Details{}, software, "Device: This device, DPoP available ✅"},
	} {
		if got := webAuthDeviceLine(test.details, test.key); got != test.want {
			t.Errorf("%s:\n got  %q\n want %q", name, got, test.want)
		}
	}
}

func TestWebAuthDefaultTokenName(t *testing.T) {
	for name, test := range map[string]struct {
		details deviceinfo.Details
		want    string
	}{
		"a Mac":             {deviceinfo.Details{User: "ada", Hostname: "Adas-MacBook-Pro.local"}, "ada@Adas-MacBook-Pro"},
		"a container":       {deviceinfo.Details{User: "root", Hostname: "3f9a2c1b7d6e"}, "root@3f9a2c1b7d6e"},
		"nobody":            {deviceinfo.Details{Hostname: "build-7"}, "unknown@build-7"},
		"a very long host":  {deviceinfo.Details{User: "ada", Hostname: strings.Repeat("h", 100)}, "ada@" + strings.Repeat("h", 60)},
		"a fully named one": {deviceinfo.Details{User: "ada", Hostname: "host.example.invalid"}, "ada@host.example.invalid"},
	} {
		if got := webAuthDefaultTokenName(test.details); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

func TestAuthHasTheLoginFlags(t *testing.T) {
	for name, usage := range map[string]string{
		"token-type":     "personal, service-account or agent",
		"token-name":     "at most 64 characters",
		"token-lifetime": "s, m, h, d, w",
	} {
		flag := authCmd.Flags().Lookup(name)
		if flag == nil || flag.DefValue != "" || !strings.Contains(flag.Usage, usage) {
			t.Fatalf("--%s: %+v", name, flag)
		}
	}
	if mode := authCmd.Flags().Lookup("mode"); mode == nil || mode.DefValue != "webauth" {
		t.Fatalf("--mode default = %+v", mode)
	}
}

// The login's record keeps the key share only for a token the Console lets be
// used offline; a Console older than that setting keeps it, as before.
func TestRelayedLoginKeepsTheKeyShareOnlyWithOfflineAccess(t *testing.T) {
	for _, test := range []struct {
		offlineAccess string
		kept          bool
	}{
		{"false", false},
		{"true", true},
		{"", true},
	} {
		console := newRelayConsole(t)
		console.offlineAccess = test.offlineAccess
		isolateLogin(t, console.server.URL)

		if _, stderr, err := runPhaseCommand(t, "", "auth"); err != nil {
			t.Fatalf("auth with offline_access %q: %v\n%s", test.offlineAccess, err, stderr)
		}
		share := savedLogin(t, relayUserID).WrappedKeyShare
		if (share != nil) != test.kept || (share != nil && *share != "share") {
			t.Fatalf("offline_access %q: saved key share = %v, want kept %v", test.offlineAccess, share, test.kept)
		}
	}
}
