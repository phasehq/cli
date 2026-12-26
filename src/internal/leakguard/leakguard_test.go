package leakguard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/remoteapi"
	"github.com/phasehq/cli/pkg/censor"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

func withEnvironment(t *testing.T, values map[string]string) {
	t.Helper()
	previous := Environment
	Environment = func(key string) string { return values[key] }
	keyMu.Lock()
	clear(cachedKeys)
	keyMu.Unlock()
	t.Cleanup(func() {
		Environment = previous
		keyMu.Lock()
		clear(cachedKeys)
		keyMu.Unlock()
	})
}

// fakeProxy answers the two control routes the way the Phase proxy does, as
// an HTTP proxy that receives absolute-form requests for phase.invalid.
type fakeProxy struct {
	mu       sync.Mutex
	key      *censor.Key
	keyCalls int
	posts    int
	sizes    []int
	entries  []*censor.Entries
	bodies   [][]byte
	// kinds holds what each registration said of its ids, entry by entry.
	kinds     [][]string
	keyStatus int
	full      bool
	// format is the matching scheme the proxy says it reads; 0 is this
	// build's own.
	format int
	// lookupOnly makes it a proxy that hands out one key, as one that reads
	// scheme 1 only does.
	lookupOnly bool
	// asked holds who each key request said the command is, and stated who
	// each registration said, with the key id it sent back.
	asked  []remoteapi.InventoryKeyRequest
	stated []remoteapi.InventoryRequest
	// keyID is what the proxy calls its keys now. A registration that sends
	// another back is refused, as by a proxy whose keys changed.
	keyID string
	// live is the key of its process a proxy hands its own login beside the
	// stored ones, and liveEntries what was registered under it.
	live        *censor.Key
	liveEntries []*censor.Entries
}

func newFakeProxy(t *testing.T) (*fakeProxy, *httptest.Server) {
	t.Helper()
	key, err := censor.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeProxy{key: key}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("phase:capability")) || r.URL.Host != "phase.invalid" {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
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
			var asked remoteapi.InventoryKeyRequest
			if json.NewDecoder(r.Body).Decode(&asked) != nil || asked.SchemaVersion != 1 || r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fake.asked = append(fake.asked, asked)
			format := censor.EntriesVersion
			if fake.format != 0 {
				format = fake.format
			}
			answer := remoteapi.InventoryKeyResponse{SchemaVersion: 1, Key: base64.StdEncoding.EncodeToString(key.LookupBytes()), Format: format, KeyID: fake.keyID}
			if !fake.lookupOnly {
				answer.ConfirmKey = base64.StdEncoding.EncodeToString(key.ConfirmBytes())
			}
			if fake.live != nil {
				answer.LiveKey, answer.LiveFormat = base64.StdEncoding.EncodeToString(fake.live.LookupBytes()), 1
			}
			_ = json.NewEncoder(w).Encode(answer)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inventory":
			body, _ := io.ReadAll(r.Body)
			fake.posts++
			if fake.full {
				w.WriteHeader(http.StatusInsufficientStorage)
				_, _ = w.Write([]byte(`{"error":{"code":"leak_inventory_full","message":"full"}}`))
				return
			}
			fake.sizes = append(fake.sizes, len(body))
			fake.bodies = append(fake.bodies, body)
			var request remoteapi.InventoryRequest
			if json.Unmarshal(body, &request) != nil || len(body) > 4<<20 || len(request.IDKinds) != len(request.Entries) ||
				(len(request.LiveEntries) != 0) != (fake.live != nil) || (fake.live != nil && len(request.LiveEntries) != len(request.Entries)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if request.KeyID != fake.keyID {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"code":"inventory_key_changed","message":"another key"}}`))
				return
			}
			fake.stated = append(fake.stated, remoteapi.InventoryRequest{Tenant: request.Tenant, Login: request.Login, KeyID: request.KeyID})
			fake.kinds = append(fake.kinds, request.IDKinds)
			answer := remoteapi.InventoryResponse{SchemaVersion: 1}
			for at, raw := range request.Entries {
				entry, err := censor.ParseEntries(raw)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fake.entries = append(fake.entries, entry)
				// What the running proxy matches by decides the answer.
				if fake.live != nil {
					if entry, err = censor.ParseEntries(request.LiveEntries[at]); err != nil {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					fake.liveEntries = append(fake.liveEntries, entry)
				}
				if entry.Partial() {
					answer.Partial++
				}
				if entry.Protected() {
					answer.Added++
				} else {
					answer.Unprotected++
				}
			}
			_ = json.NewEncoder(w).Encode(answer)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return fake, server
}

func sessionEnvironment(server *httptest.Server) map[string]string {
	proxy := strings.Replace(server.URL, "http://", "http://phase:capability@", 1)
	return map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": proxy}
}

func TestOutsideASessionNothingHappens(t *testing.T) {
	fake, server := newFakeProxy(t)
	for _, environment := range []map[string]string{
		{},
		{"HTTPS_PROXY": strings.Replace(server.URL, "http://", "http://phase:capability@", 1)},
	} {
		withEnvironment(t, environment)
		if Active() {
			t.Fatalf("%v counts as a session", environment)
		}
		if _, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_0123456789abcdefghij"}}); err != nil {
			t.Fatal(err)
		}
	}
	if fake.keyCalls != 0 || fake.posts != 0 {
		t.Fatal("a call was made outside a session")
	}
}

// A session whose environment kept the marker and lost the proxy, as after a
// filter that strips proxy variables, is a session that cannot protect what
// it hands out, not a shell outside any session: the registration fails as it
// does when the session's proxy is down. Another source's proxy is still
// used when there is one.
func TestASessionMarkerWithNoProxyIsABrokenSession(t *testing.T) {
	withEnvironment(t, map[string]string{"PHASE_AI_ENABLED": "1"})
	value := []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_0123456789abcdefghij"}}
	found := Locate()
	if len(found) != 1 || !found[0].InSession() || found[0].URL != "" {
		t.Fatalf("a session with no proxy in its environment was located as %+v", found)
	}
	if _, err := found[0].Register(context.Background(), value); !errors.Is(err, ErrNotListening) {
		t.Fatalf("registering with a session that names no proxy: %v", err)
	}
	if _, err := registerAll(context.Background(), value); !errors.Is(err, ErrNotListening) {
		t.Fatalf("registering in a session that names no proxy: %v", err)
	}

	machine, server := newFakeProxy(t)
	withSource(t, Source{Name: "runtime", Find: func() (string, bool) { return capabilityURL(server), true }})
	if found := Locate(); len(found) != 1 || found[0].Source != "runtime" {
		t.Fatalf("a proxy another source finds was passed over: %+v", found)
	}
	if result, err := registerAll(context.Background(), value); err != nil || result.Added != 1 || machine.posts != 1 {
		t.Fatalf("registering with the proxy another source found: %+v %v", result, err)
	}
}

func TestConfigValuesAreNotRegisteredAndCostNothing(t *testing.T) {
	fake, server := newFakeProxy(t)
	withEnvironment(t, sessionEnvironment(server))
	if _, err := registerAll(context.Background(), []Value{{Type: "config", ID: "x", Value: "debug-level-config-value-0001"}, {Type: "secret", ID: "y", Value: "  "}}); err != nil {
		t.Fatal(err)
	}
	if fake.keyCalls != 0 || fake.posts != 0 {
		t.Fatal("config values were registered")
	}
}

func TestRegisterSendsKeyedHashesOnlyAndFetchesTheKeyOnce(t *testing.T) {
	fake, server := newFakeProxy(t)
	withEnvironment(t, sessionEnvironment(server))
	value := "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"
	for i := 0; i < 2; i++ {
		result, err := registerAll(context.Background(), []Value{
			{Type: "secret", ID: "secret-uuid-1", Value: value},
			{Type: "Sealed", ID: "DATABASE URL", Value: "postgres://u:Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3@db:5432/app"},
			{Type: "dynamic", ID: "lease-1", Value: "abc"},
			{Type: "secret", ID: "secret-uuid-2", Value: `{"api_token":"Zx9Qv7Lm3Tn8Rk2Wp6Yc4Hd1Bf5Gj0Ks","ref_code":"Q7xL2mR9vT4kP8wZ"}`},
		})
		if err != nil || result.Added != 3 || result.Unprotected != 1 || result.Partial != 1 {
			t.Fatalf("register: %+v %v", result, err)
		}
	}
	if fake.keyCalls != 1 {
		t.Fatalf("the key was fetched %d times", fake.keyCalls)
	}
	for _, body := range fake.bodies {
		if strings.Contains(string(body), value) || strings.Contains(string(body), "Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3") ||
			strings.Contains(string(body), base64.StdEncoding.EncodeToString([]byte(value))) {
			t.Fatal("a registration carries a value")
		}
	}
	placeholders := map[string]bool{}
	for _, entry := range fake.entries {
		placeholders[entry.Placeholder()] = true
	}
	if !placeholders["ph:secret:secret-uuid-1"] || !placeholders["ph:sealed:"+PlaceholderID("DATABASE URL")] || !placeholders["ph:dynamic:lease-1"] {
		t.Fatalf("placeholders: %v", placeholders)
	}
	// The index the proxy builds from them finds the value.
	index, _ := censor.NewIndex(fake.key, censor.IndexOptions{})
	for _, entry := range fake.entries {
		if err := index.Add(entry); err != nil {
			t.Fatal(err)
		}
	}
	out, report, err := index.RewriteJSON([]byte(`{"messages":["`+value+`"]}`), censor.ScanOptions{})
	if err != nil || !report.Changed || strings.Contains(string(out), value) {
		t.Fatalf("the registered value is not found: %s", out)
	}
}

// A proxy of another version still gets its values: the client indexes in
// the scheme the proxy reads, or says it cannot when it does not know it.
func TestRegisterUsesTheSchemeTheProxyReads(t *testing.T) {
	value := "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"
	for _, scheme := range censor.SupportedSchemes() {
		fake, server := newFakeProxy(t)
		fake.format = scheme
		withEnvironment(t, sessionEnvironment(server))
		result, err := registerAll(context.Background(), []Value{
			{Type: "secret", ID: "one", Value: value},
			{Type: "secret", ID: "short", Value: "abc"},
		})
		if err != nil || result.Added != 1 || result.Unprotected != 1 {
			t.Fatalf("a proxy that reads scheme %d: %+v %v", scheme, result, err)
		}
		index, _ := censor.NewIndex(fake.key, censor.IndexOptions{})
		for _, entry := range fake.entries {
			if entry.Version != scheme {
				t.Fatalf("a proxy that reads scheme %d was sent scheme %d", scheme, entry.Version)
			}
			if err := index.Add(entry); err != nil {
				t.Fatal(err)
			}
		}
		if out, _ := index.Redact([]byte("the value is " + value)); strings.Contains(string(out), value) {
			t.Fatalf("scheme %d: the registered value is not found", scheme)
		}
	}
	fake, server := newFakeProxy(t)
	fake.format = 99
	withEnvironment(t, sessionEnvironment(server))
	_, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "one", Value: value}})
	if err == nil || !strings.Contains(err.Error(), "does not read") || fake.posts != 0 {
		t.Fatalf("a proxy that reads a scheme this build does not know: %v, %d registrations", err, fake.posts)
	}
}

// What a client registers is confirmed with the confirming key it was
// handed, and a proxy that hands out none is not registered with.
func TestRegisterConfirmsWithTheKeyOfItsOwnLogin(t *testing.T) {
	// No pattern rule knows this value: only the index can find it.
	value := "Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aSxW3e"
	fake, server := newFakeProxy(t)
	withEnvironment(t, sessionEnvironment(server))
	if result, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "one", Value: value}}); err != nil || result.Added != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	other, err := fake.key.WithConfirm(bytes.Repeat([]byte{7}, censor.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]*censor.Key{"its own login's": fake.key, "another login's": other} {
		index, _ := censor.NewIndex(fake.key, censor.IndexOptions{})
		if err := index.AddKeyed(key, fake.entries[0]); err != nil {
			t.Fatal(err)
		}
		out, _ := index.Redact([]byte("the value is " + value))
		if matched := !strings.Contains(string(out), value); matched != (key == fake.key) {
			t.Fatalf("under %s confirming key the value matched: %v", name, matched)
		}
	}
	for _, scheme := range []int{1, censor.EntriesVersion} {
		fake, server := newFakeProxy(t)
		fake.format, fake.lookupOnly = scheme, true
		withEnvironment(t, sessionEnvironment(server))
		if _, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "one", Value: value}}); err == nil || fake.posts != 0 {
			t.Fatalf("scheme %d with no confirming key: %v, %d registrations", scheme, err, fake.posts)
		}
	}
}

// A proxy that keeps what its own login registers hands that login a key of
// its process as well. The client then registers each value twice in one
// request: under the stored keys for the store, and under the process's key,
// in the scheme from before a store, for the running proxy to match by.
func TestAClientHandedALiveKeyRegistersEachValueUnderBoth(t *testing.T) {
	const hexKey = "3b7e1a9c5d2f4e6081a2b3c4d5e6f70812345678c0ffee11deadbeef01234567"
	fake, server := newFakeProxy(t)
	live, err := censor.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	fake.live = live
	withEnvironment(t, sessionEnvironment(server))
	result, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "one", Value: hexKey}, {Type: "secret", ID: "short", Value: "abc"}})
	if err != nil || result.Added != 1 || result.Unprotected != 1 || fake.posts != 1 || fake.keyCalls != 1 {
		t.Fatalf("%+v %v, %d registrations", result, err, fake.posts)
	}
	if len(fake.entries) != 2 || len(fake.liveEntries) != 2 {
		t.Fatalf("%d entries and %d live entries for two values", len(fake.entries), len(fake.liveEntries))
	}
	for at, stored := range fake.entries {
		if made := fake.liveEntries[at]; stored.Version != censor.EntriesVersion || made.Version != 1 || made.Type != stored.Type || made.ID != stored.ID || made.Protected() != stored.Protected() {
			t.Fatalf("value %d: stored entries of scheme %d and live ones of scheme %d for %s", at, stored.Version, made.Version, made.ID)
		}
	}
	// A piece no 24 characters hashed together lie in: found by what was made
	// under the process's key, and not by what a store keeps.
	piece := hexKey[3:40]
	running, _ := censor.NewIndex(live, censor.IndexOptions{})
	if err := running.Add(fake.liveEntries[0]); err != nil {
		t.Fatal(err)
	}
	kept, _ := censor.NewIndex(fake.key, censor.IndexOptions{})
	if err := kept.Add(fake.entries[0]); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		index *censor.Index
		want  string
	}{"the running proxy's": {running, "x ph:secret:one y ph:secret:one"}, "the store's": {kept, "x ph:secret:one y " + piece}} {
		if out, _ := c.index.Redact([]byte("x " + hexKey + " y " + piece)); string(out) != c.want {
			t.Fatalf("by %s entries: %q", name, out)
		}
	}
	// The two sets of one value travel together, under the proxy's limit.
	previous := maxBatchBytes
	maxBatchBytes = 300 << 10
	t.Cleanup(func() { maxBatchBytes = previous })
	var values []Value
	for i := 0; i < 6; i++ {
		raw := make([]byte, 3<<10)
		_, _ = rand.Read(raw)
		values = append(values, Value{Type: "secret", ID: "big-" + string(rune('a'+i)), Value: base64.StdEncoding.EncodeToString(raw)[:4<<10]})
	}
	fake.posts, fake.sizes, fake.entries, fake.liveEntries = 0, nil, nil, nil
	if result, err := registerAll(context.Background(), values); err != nil || result.Added != 6 || fake.posts < 3 || len(fake.liveEntries) != 6 {
		t.Fatalf("large values: %+v %v, %d registrations", result, err, fake.posts)
	}
	for _, size := range fake.sizes {
		if size > maxBatchBytes+maxBatchBytes/4 {
			t.Fatalf("a registration of %d bytes is over the batch limit", size)
		}
	}
}

// A value whose two sets of entries do not fit one registration together is
// still matched by the running proxy: what would have gone to the store is
// sent as too long to keep.
func TestAValueTooLargeToRegisterTwiceIsNotStored(t *testing.T) {
	raw := make([]byte, censor.MaxValueLength)
	_, _ = rand.Read(raw)
	text := base64.StdEncoding.EncodeToString(raw)
	var lines []string
	for len(text) > 64 {
		lines, text = append(lines, text[:64]), text[64:]
	}
	value := strings.Join(lines, "\n")[:censor.MaxValueLength-1]
	fake, server := newFakeProxy(t)
	live, err := censor.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	fake.live = live
	withEnvironment(t, sessionEnvironment(server))
	sizes := map[int]int{}
	for scheme, key := range map[int]*censor.Key{1: live, censor.EntriesVersion: fake.key} {
		made, err := censor.IndexValueScheme(key, scheme, "secret", "large", value)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := made.Marshal()
		sizes[scheme] = len(wire)
	}
	if sizes[1] > maxEntryBytes || sizes[censor.EntriesVersion] > maxEntryBytes || sizes[1]+sizes[censor.EntriesVersion] <= maxEntryBytes {
		t.Fatalf("the value's entries are %v bytes: not one that fits alone and not together", sizes)
	}
	result, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "large", Value: value}})
	if err != nil || result.Added != 1 || fake.posts != 1 || len(fake.liveEntries) != 1 {
		t.Fatalf("%+v %v, %d registrations", result, err, fake.posts)
	}
	if made, stored := fake.liveEntries[0], fake.entries[0]; !made.Protected() || stored.Protected() || len(stored.Unprotected) != 1 || stored.Unprotected[0].Reason != censor.ReasonTooLong || fake.sizes[0] > 4<<20 {
		t.Fatalf("live entries protect: %v; stored entries: %+v; %d bytes sent", made.Protected(), stored.Unprotected, fake.sizes[0])
	}
}

func TestLargeRegistrationsAreSplitUnderTheProxyLimit(t *testing.T) {
	fake, server := newFakeProxy(t)
	withEnvironment(t, sessionEnvironment(server))
	previous := maxBatchBytes
	maxBatchBytes = 300 << 10
	t.Cleanup(func() { maxBatchBytes = previous })
	var values []Value
	for i := 0; i < 6; i++ {
		raw := make([]byte, 3<<10)
		_, _ = rand.Read(raw)
		values = append(values, Value{Type: "secret", ID: "big-" + string(rune('a'+i)), Value: base64.StdEncoding.EncodeToString(raw)[:4<<10]})
	}
	result, err := registerAll(context.Background(), values)
	if err != nil || result.Added != 6 {
		t.Fatalf("register: %+v %v", result, err)
	}
	if fake.posts < 2 {
		t.Fatalf("%d posts for %d large values", fake.posts, len(values))
	}
	for _, size := range fake.sizes {
		if size > maxBatchBytes+maxBatchBytes/4 {
			t.Fatalf("a registration of %d bytes is over the batch limit", size)
		}
	}
}

func TestRegisterFailsFastWhenTheProxyIsDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	withEnvironment(t, map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": "http://phase:capability@" + address})
	started := time.Now()
	// Nothing listens there: that is its own error, since it means no proxy
	// runs rather than a proxy that failed. It costs one dial, which is over
	// at once where the system refuses at once and after the dial timeout
	// where it is slow to, as Windows can be, and never the registration's
	// whole time.
	if _, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}}); !errors.Is(err, ErrNotListening) {
		t.Fatalf("a registration with nothing listening came back as %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*Timeout {
		t.Fatalf("a failed registration took %v", elapsed)
	}

	// A proxy that refuses the key, or one off this machine, fails too, and
	// neither is a proxy that is not running.
	fake, server := newFakeProxy(t)
	fake.keyStatus = http.StatusServiceUnavailable
	withEnvironment(t, sessionEnvironment(server))
	if _, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}}); err == nil || errors.Is(err, ErrNotListening) {
		t.Fatalf("a refused key request: %v", err)
	}
	withEnvironment(t, map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": "http://phase:capability@proxy.example.com:9543"})
	if _, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}}); err == nil || errors.Is(err, ErrNotListening) {
		t.Fatalf("a remote proxy: %v", err)
	}
	// A proxy that goes away between the key and the values is not running
	// either.
	fake, server = newFakeProxy(t)
	withEnvironment(t, sessionEnvironment(server))
	if _, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}}); err != nil || fake.keyCalls != 1 {
		t.Fatalf("the first registration: %v", err)
	}
	server.Close()
	if _, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "y", Value: "sk_" + "live_Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gF"}}); !errors.Is(err, ErrNotListening) {
		t.Fatalf("a registration with a proxy that went away came back as %v", err)
	}
}

// A proxy that accepts the connection and does not answer in time is a proxy
// that failed, not one that is not running.
func TestAProxyThatDoesNotAnswerIsNotAProxyThatIsNotRunning(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	held := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			held <- conn
		}
	}()
	defer func() {
		for {
			select {
			case conn := <-held:
				_ = conn.Close()
			default:
				return
			}
		}
	}()
	withEnvironment(t, map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": "http://phase:capability@" + listener.Addr().String()})
	started := time.Now()
	_, err = registerAll(context.Background(), []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}})
	if err == nil || errors.Is(err, ErrNotListening) {
		t.Fatalf("a proxy that did not answer: %v", err)
	}
	if elapsed := time.Since(started); elapsed < Timeout/2 || elapsed > 3*Timeout {
		t.Fatalf("a proxy that did not answer was waited for %v", elapsed)
	}
}

func TestPlaceholderIDNeverHoldsAnythingButTheName(t *testing.T) {
	if PlaceholderID("DATABASE_URL") != "DATABASE_URL" {
		t.Fatal("a key name that fits is used as it is")
	}
	id := PlaceholderID("DATABASE URL/with spaces")
	if !identifier.MatchString(id) || strings.Contains(id, " ") {
		t.Fatalf("id %q", id)
	}
	if PlaceholderID("DATABASE URL/with spaces") != id {
		t.Fatal("the id is not deterministic")
	}
}

// A full inventory is its own error: the proxy answered, so nothing may say
// it could not be reached.
func TestAFullInventoryIsNotAnUnreachableProxy(t *testing.T) {
	fake, server := newFakeProxy(t)
	fake.full = true
	withEnvironment(t, sessionEnvironment(server))
	_, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}})
	if !errors.Is(err, ErrInventoryFull) {
		t.Fatalf("a full inventory came back as %v", err)
	}
}

// withSource adds a source for the length of a test.
func withSource(t *testing.T, source Source) {
	t.Helper()
	sourcesMu.Lock()
	previous := sources
	sourcesMu.Unlock()
	AddSource(source)
	t.Cleanup(func() {
		sourcesMu.Lock()
		sources = previous
		sourcesMu.Unlock()
	})
}

func capabilityURL(server *httptest.Server) string {
	return strings.Replace(server.URL, "http://", "http://phase:capability@", 1)
}

// A proxy is looked for through every source, the session's own environment
// first, and every one that is found is registered with: each reads model
// traffic the others do not see. Before, only the first one found was, and a
// proxy that reads what the tools on the machine send never learnt a value
// handed out inside a session, or while another proxy ran.
func TestEveryProxyFoundIsRegisteredWith(t *testing.T) {
	session, sessionServer := newFakeProxy(t)
	machine, machineServer := newFakeProxy(t)
	later, laterServer := newFakeProxy(t)
	// A value no pattern rule knows the format of: only a proxy that was told
	// of it finds it.
	secret := "Vq8Lm2Zr6Tx4Nb9Wc1Ke7Hy3Jd5Sa0Pf"
	value := []Value{{Type: "secret", ID: "x", Value: secret}}
	machineRuns := true
	withSource(t, Source{Name: "runtime", Find: func() (string, bool) { return capabilityURL(machineServer), machineRuns }})
	withSource(t, Source{Name: "later", Find: func() (string, bool) { return capabilityURL(laterServer), true }})
	// A source without a name or a way to look is not kept.
	sourcesMu.RLock()
	before := len(sources)
	sourcesMu.RUnlock()
	AddSource(Source{Name: "", Find: func() (string, bool) { return capabilityURL(laterServer), true }})
	AddSource(Source{Name: "nothing"})
	sourcesMu.RLock()
	if len(sources) != before || sources[0].Name != SourceSession {
		t.Fatalf("the sources: %d, first %q", len(sources), sources[0].Name)
	}
	sourcesMu.RUnlock()
	posts := func() [3]int {
		var counts [3]int
		for index, fake := range []*fakeProxy{session, machine, later} {
			fake.mu.Lock()
			counts[index] = fake.posts
			fake.mu.Unlock()
		}
		return counts
	}
	named := func(found []Proxy) []string {
		names := make([]string, 0, len(found))
		for _, proxy := range found {
			names = append(names, proxy.Source)
		}
		return names
	}

	// Inside a session the session's own proxy comes first, and it is the
	// one whose outcome Register returns. The others are registered with too.
	withEnvironment(t, sessionEnvironment(sessionServer))
	found := Locate()
	if got := named(found); len(got) != 3 || got[0] != SourceSession || got[1] != "runtime" || got[2] != "later" {
		t.Fatalf("inside a session: %v", got)
	}
	if !found[0].InSession() || found[1].InSession() || found[2].InSession() || found[1].URL != capabilityURL(machineServer) {
		t.Fatalf("inside a session: %+v", found)
	}
	if result, err := registerAll(context.Background(), value); err != nil || result.Added != 1 || posts() != [3]int{1, 1, 1} {
		t.Fatalf("inside a session: %+v %v, registrations %v", result, err, posts())
	}
	// Each proxy's key is fetched once in a process, although the
	// registrations go from one proxy to the next and back.
	if result, err := registerAll(context.Background(), value); err != nil || result.Added != 1 || posts() != [3]int{2, 2, 2} {
		t.Fatalf("inside a session, again: %+v %v, registrations %v", result, err, posts())
	}
	if session.keyCalls != 1 || machine.keyCalls != 1 || later.keyCalls != 1 {
		t.Fatalf("the keys were fetched %d, %d and %d times", session.keyCalls, machine.keyCalls, later.keyCalls)
	}

	// With no proxy in the environment, every other source that finds one.
	withEnvironment(t, map[string]string{})
	if got := named(Locate()); len(got) != 2 || got[0] != "runtime" || got[1] != "later" {
		t.Fatalf("outside a session: %v", got)
	}
	if result, err := registerAll(context.Background(), value); err != nil || result.Added != 1 || posts() != [3]int{2, 3, 3} {
		t.Fatalf("outside a session: %+v %v, registrations %v", result, err, posts())
	}
	// A source that finds nothing is left out, and the ones after it are not.
	machineRuns = false
	if got := named(Locate()); len(got) != 1 || got[0] != "later" {
		t.Fatalf("after one found nothing: %v", got)
	}
	if result, err := registerAll(context.Background(), value); err != nil || result.Added != 1 || posts() != [3]int{2, 3, 4} {
		t.Fatalf("after one found nothing: %+v %v, registrations %v", result, err, posts())
	}

	// The value is known to each proxy under that proxy's own key, and has
	// the same placeholder at each: the type and the id are the caller's.
	var replaced []string
	for _, fake := range []*fakeProxy{session, machine, later} {
		index, _ := censor.NewIndex(fake.key, censor.IndexOptions{})
		if err := index.Add(fake.entries[0]); err != nil {
			t.Fatal(err)
		}
		out, report, err := index.RewriteJSON([]byte(`{"messages":["`+secret+`"]}`), censor.ScanOptions{})
		if err != nil || !report.Changed {
			t.Fatalf("a proxy does not find the value it was told of: %s %v", out, err)
		}
		replaced = append(replaced, string(out))
	}
	if replaced[0] != `{"messages":["ph:secret:x"]}` || replaced[1] != replaced[0] || replaced[2] != replaced[0] {
		t.Fatalf("the same value is replaced differently by each proxy: %q", replaced)
	}
	if string(session.bodies[0]) == string(machine.bodies[0]) {
		t.Fatal("two proxies were sent the same entries: one of them was indexed with the other's key")
	}
	// Another proxy's index finds nothing in them.
	wrong, _ := censor.NewIndex(machine.key, censor.IndexOptions{})
	if err := wrong.Add(session.entries[0]); err != nil {
		t.Fatal(err)
	}
	if _, report, err := wrong.RewriteJSON([]byte(`{"messages":["`+secret+`"]}`), censor.ScanOptions{}); err != nil || report.Changed {
		t.Fatalf("entries made with one proxy's key are found with another's: %v", err)
	}

	// A proxy two sources find is one proxy: it is registered with once, as
	// the session's own when the session's environment names it.
	machineRuns = true
	withEnvironment(t, sessionEnvironment(machineServer))
	found = Locate()
	if got := named(found); len(got) != 2 || got[0] != SourceSession || got[1] != "later" || found[0].URL != capabilityURL(machineServer) {
		t.Fatalf("a session whose proxy another source finds too: %+v", found)
	}
	if result, err := registerAll(context.Background(), value); err != nil || result.Added != 1 || posts() != [3]int{2, 4, 5} {
		t.Fatalf("a session whose proxy another source finds too: %+v %v, registrations %v", result, err, posts())
	}
	machineRuns = false

	// What Register returns is what the first proxy came to, whatever the
	// ones after it did.
	withSource(t, Source{Name: "gone", Find: func() (string, bool) { return closedProxy(t), true }})
	withEnvironment(t, map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": closedProxy(t)})
	if _, err := registerAll(context.Background(), value); !errors.Is(err, ErrNotListening) || posts() != [3]int{2, 4, 6} {
		t.Fatalf("a session whose proxy is gone: %v, registrations %v", err, posts())
	}
	withEnvironment(t, sessionEnvironment(sessionServer))
	if result, err := registerAll(context.Background(), value); err != nil || result.Added != 1 || posts() != [3]int{3, 4, 7} {
		t.Fatalf("a session with a proxy that is gone after it: %+v %v, registrations %v", result, err, posts())
	}
}

// stalledProxy is the URL of a proxy that takes a connection and never
// answers on it.
func stalledProxy(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			_ = conn.Close()
		}
	})
	return "http://phase:capability@" + listener.Addr().String()
}

// The proxies a command found are registered with one after another, and the
// command does not wait on each of them as long as it would on one. The first
// registration has its usual bounds. Each one after it has what is left of
// Timeout since the first began, and never less than one dial timeout: a
// proxy that is away or does not answer costs the ones after it that much and
// no more, and they are still registered with.
func TestProxiesFoundTogetherShareTheTimeOfOneRegistration(t *testing.T) {
	value := []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}}
	// Where the system is slow to refuse a connection nothing listens for.
	slowRefusals(t, 2*time.Second)
	// dials holds how long each proxy's connection was given to be made.
	dials := map[string]time.Duration{}
	slow := controlClient
	controlClient = func(rawProxyURL string, dial, timeout time.Duration) (*http.Client, error) {
		dials[rawProxyURL] = dial
		return slow(rawProxyURL, dial, timeout)
	}
	t.Cleanup(func() { controlClient = slow })
	first, firstServer := newFakeProxy(t)
	last, lastServer := newFakeProxy(t)
	stalled, gone := stalledProxy(t), closedProxy(t)
	withEnvironment(t, map[string]string{})
	withSource(t, Source{Name: "first", Find: func() (string, bool) { return capabilityURL(firstServer), true }})
	withSource(t, (&restartingSource{restarting: true}).source())
	withSource(t, Source{Name: "stalled", Find: func() (string, bool) { return stalled, true }})
	withSource(t, Source{Name: "gone", Find: func() (string, bool) { return gone, true }})
	withSource(t, Source{Name: "last", Find: func() (string, bool) { return capabilityURL(lastServer), true }})
	found := Locate()
	if len(found) != 5 || found[1].Source != "runtime" || found[1].URL != "" {
		t.Fatalf("the proxies found: %+v", found)
	}
	// took registers with one of them and says how long that took.
	took := func(proxy Proxy) (Result, time.Duration, error) {
		began := time.Now()
		result, err := proxy.Register(context.Background(), value)
		return result, time.Since(began), err
	}

	// A registration of nothing is no registration: the time is not counted
	// from it.
	if _, err := found[0].Register(context.Background(), []Value{{Type: "config", ID: "LOG_LEVEL", Value: "debug-level-value"}}); err != nil || !found[0].turns.began.IsZero() {
		t.Fatalf("a registration of nothing: %v, counted from %v", err, found[0].turns.began)
	}
	started := time.Now()
	if result, elapsed, err := took(found[0]); err != nil || result.Added != 1 || elapsed > Timeout/2 {
		t.Fatalf("the first proxy: %+v %v after %v", result, err, elapsed)
	}
	// A proxy that is restarting is waited for as long as is left of Timeout
	// since the first registration began, which here is nearly all of it.
	_, elapsed, err := took(found[1])
	if !errors.Is(err, ErrRestarting) || elapsed < Timeout*7/10 || time.Since(started) > Timeout+Timeout/4 {
		t.Fatalf("a proxy that stayed away: %v after %v, %v after the first began", err, elapsed, time.Since(started))
	}
	// Nothing is left. A proxy that takes the connection and does not answer
	// is given one dial timeout, and is a proxy that failed.
	_, elapsed, err = took(found[2])
	if err == nil || errors.Is(err, ErrNotListening) || errors.Is(err, ErrRestarting) || elapsed < dialTimeout*7/10 || elapsed > dialTimeout+Timeout/4 {
		t.Fatalf("a proxy that did not answer, with no time left: %v after %v", err, elapsed)
	}
	// One nothing listens at is still told from it, although the system does
	// not refuse the connection: the dial has half of that time, so it is the
	// dial that runs out, and is seen to, before the registration does.
	_, elapsed, err = took(found[3])
	if !errors.Is(err, ErrNotListening) || elapsed < dialTimeout*4/10 || elapsed > dialTimeout+Timeout/4 {
		t.Fatalf("a proxy nothing listens at, with no time left: %v after %v", err, elapsed)
	}
	if dials[capabilityURL(firstServer)] != dialTimeout || dials[stalled] != dialTimeout/2 || dials[gone] != dialTimeout/2 {
		t.Fatalf("the dials were given %v, of a dial timeout of %v", dials, dialTimeout)
	}
	// And a proxy that runs is registered with, however late its turn comes.
	if result, elapsed, err := took(found[4]); err != nil || result.Added != 1 || last.posts != 1 || first.posts != 1 || elapsed > dialTimeout {
		t.Fatalf("the last proxy: %+v %v after %v", result, err, elapsed)
	}
	// All of it took Timeout and one dial timeout for each proxy after the
	// first that was not there, at the most.
	if total := time.Since(started); total > Timeout+3*dialTimeout {
		t.Fatalf("five proxies, three of them away, took %v", total)
	}
}

// The time the proxies found together share is counted from the first
// registration with any of them.
func TestTheFirstRegistrationHasItsUsualBounds(t *testing.T) {
	// A proxy that was not found with others shares nothing.
	var alone *turns
	if _, limited := alone.next(); limited {
		t.Fatal("a proxy on its own was held to another's time")
	}
	shared := &turns{}
	if _, limited := shared.next(); limited {
		t.Fatal("the first registration was held to less than its usual bounds")
	}
	if allowed, limited := shared.next(); !limited || allowed > Timeout || allowed < Timeout*9/10 {
		t.Fatalf("right after the first began: %v, limited %v", allowed, limited)
	}
	shared.began = time.Now().Add(-Timeout / 2)
	if allowed, limited := shared.next(); !limited || allowed > Timeout/2 || allowed < Timeout*4/10 {
		t.Fatalf("half of the time later: %v, limited %v", allowed, limited)
	}
	// Once it is spent a proxy still has one dial timeout.
	for _, ago := range []time.Duration{Timeout - dialTimeout/2, Timeout, 5 * Timeout} {
		shared.began = time.Now().Add(-ago)
		if allowed, limited := shared.next(); !limited || allowed != dialTimeout {
			t.Fatalf("%v after the first began: %v, limited %v", ago, allowed, limited)
		}
	}
}

// When no source finds a proxy nothing is registered and nothing is called.
func TestNoProxyFoundCostsNothing(t *testing.T) {
	fake, _ := newFakeProxy(t)
	withEnvironment(t, map[string]string{})
	withSource(t, Source{Name: "runtime", Find: func() (string, bool) { return "", false }})
	// A source that says it found a proxy and names none found none.
	withSource(t, Source{Name: "empty", Find: func() (string, bool) { return "", true }})
	if found := Locate(); len(found) != 0 {
		t.Fatalf("a proxy was found: %+v", found)
	}
	result, err := registerAll(context.Background(), []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}})
	if err != nil || result != (Result{}) || fake.keyCalls != 0 || fake.posts != 0 {
		t.Fatalf("with no proxy: %+v %v", result, err)
	}
}

// A registration says of each id whether it is a secret's key name, in step
// with its entries however they are split.
func TestRegistrationSaysWhatEachIDIs(t *testing.T) {
	fake, server := newFakeProxy(t)
	withEnvironment(t, sessionEnvironment(server))
	previous := maxBatchBytes
	maxBatchBytes = 40 << 10
	t.Cleanup(func() { maxBatchBytes = previous })
	var values []Value
	for i := 0; i < 8; i++ {
		raw := make([]byte, 600)
		_, _ = rand.Read(raw)
		values = append(values, Value{Type: "secret", ID: "value-" + string(rune('a'+i)), KeyName: i%3 == 0, Value: base64.StdEncoding.EncodeToString(raw)})
	}
	// A value that cannot be protected still says what its id is.
	values = append(values, Value{Type: "secret", ID: "LOG LEVEL", KeyName: true, Value: "abc"})
	result, err := registerAll(context.Background(), values)
	if err != nil || result.Added != 8 || result.Unprotected != 1 {
		t.Fatalf("register: %+v %v", result, err)
	}
	if fake.posts < 2 {
		t.Fatalf("%d posts: the registration was not split", fake.posts)
	}
	wanted := map[string]string{}
	for _, value := range values {
		kind := remoteapi.InventoryIDPhase
		if value.KeyName {
			kind = remoteapi.InventoryIDKeyName
		}
		wanted[PlaceholderID(value.ID)] = kind
	}
	said := map[string]string{}
	index := 0
	for _, kinds := range fake.kinds {
		for _, kind := range kinds {
			said[fake.entries[index].ID] = kind
			index++
		}
	}
	if len(said) != len(values) || index != len(fake.entries) {
		t.Fatalf("%d ids were described for %d values", len(said), len(values))
	}
	for id, kind := range wanted {
		if said[id] != kind {
			t.Errorf("%s was registered as %q, want %q", id, said[id], kind)
		}
	}
	for _, body := range fake.bodies {
		if !strings.Contains(string(body), `"idKinds":["`) {
			t.Fatalf("a registration does not say what its ids are: %.80s", body)
		}
	}
}

// closedProxy is the URL of a proxy nothing listens at.
func closedProxy(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return "http://phase:capability@" + address
}

// restartingSource is a source whose proxy is away for a while: it is found
// at found, which the test changes, and says it is restarting while it is.
type restartingSource struct {
	mu         sync.Mutex
	found      string
	restarting bool
	asked      int
}

func (s *restartingSource) set(found string, restarting bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.found, s.restarting = found, restarting
}

// timesAsked is how often the source was asked whether it is restarting.
func (s *restartingSource) timesAsked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

func (s *restartingSource) source() Source {
	return Source{
		Name: "runtime",
		Find: func() (string, bool) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.found, s.found != ""
		},
		Restarting: func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.asked++
			return s.restarting
		},
	}
}

// A proxy that is restarting takes no registration for a moment: it is
// starting, or between two sessions with its listener closed. A value handed
// out then would never reach the inventory it comes back with, so the
// registration waits for it, for Timeout in all.
func TestARegistrationWaitsForAProxyThatIsRestarting(t *testing.T) {
	value := []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}}
	for name, start := range map[string]func(t *testing.T) string{
		// Its source does not find it yet.
		"not found yet": func(*testing.T) string { return "" },
		// Its source still points at it, and nothing listens there.
		"found where nothing listens": closedProxy,
	} {
		t.Run(name+", back in time", func(t *testing.T) {
			fake, server := newFakeProxy(t)
			withEnvironment(t, map[string]string{})
			away := &restartingSource{found: start(t), restarting: true}
			withSource(t, away.source())
			found := Locate()
			if len(found) != 1 || found[0].InSession() || found[0].Source != "runtime" {
				t.Fatalf("a proxy that is restarting was not found: %+v", found)
			}
			go func() {
				time.Sleep(150 * time.Millisecond)
				away.set(capabilityURL(server), true)
			}()
			started := time.Now()
			result, err := registerAll(context.Background(), value)
			if elapsed := time.Since(started); err != nil || result.Added != 1 || fake.posts != 1 || elapsed < 100*time.Millisecond || elapsed > Timeout+500*time.Millisecond {
				t.Fatalf("a registration with a proxy back after 150ms: %+v %v after %v", result, err, elapsed)
			}
		})
		t.Run(name+", not back in time", func(t *testing.T) {
			withEnvironment(t, map[string]string{})
			away := &restartingSource{found: start(t), restarting: true}
			withSource(t, away.source())
			started := time.Now()
			result, err := registerAll(context.Background(), value)
			elapsed := time.Since(started)
			// Its own error: a proxy runs, and the values are not protected.
			if !errors.Is(err, ErrRestarting) || errors.Is(err, ErrNotListening) || result != (Result{}) {
				t.Fatalf("a registration with a proxy that stayed away: %+v %v", result, err)
			}
			if elapsed < Timeout*8/10 || elapsed > 2*Timeout {
				t.Fatalf("a proxy that is restarting was waited for %v, not about %v", elapsed, Timeout)
			}
		})
		t.Run(name+", gone for good", func(t *testing.T) {
			withEnvironment(t, map[string]string{})
			away := &restartingSource{found: start(t), restarting: true}
			withSource(t, away.source())
			found := Locate()
			if len(found) != 1 {
				t.Fatalf("a proxy that is restarting was not found: %+v", found)
			}
			proxy := found[0]
			// Its process ends while it is waited for: no proxy runs.
			go func() {
				time.Sleep(100 * time.Millisecond)
				away.set("", false)
			}()
			started := time.Now()
			_, err := proxy.Register(context.Background(), value)
			if elapsed := time.Since(started); !errors.Is(err, ErrNotListening) || elapsed > Timeout*8/10 {
				t.Fatalf("a proxy that went away for good: %v after %v", err, elapsed)
			}
		})
	}

	// A source that does not say its proxy is restarting is not waited for,
	// and is not even asked when there is nothing to register. Not waited for
	// is one dial: that is at most the dial timeout, where the system takes
	// its time to refuse, and well short of the wait.
	oneDial := dialTimeout + Timeout/2
	withEnvironment(t, map[string]string{})
	gone := &restartingSource{found: closedProxy(t)}
	withSource(t, gone.source())
	started := time.Now()
	if _, err := registerAll(context.Background(), value); !errors.Is(err, ErrNotListening) || time.Since(started) > oneDial {
		t.Fatalf("a proxy that is not running: %v after %v", err, time.Since(started))
	}
	gone.set(closedProxy(t), true)
	proxy := Locate()[0]
	asked := gone.timesAsked()
	if result, err := proxy.Register(context.Background(), []Value{{Type: "config", ID: "LOG_LEVEL", Value: "debug-level-value"}}); err != nil || result != (Result{}) || gone.timesAsked() != asked {
		t.Fatalf("a registration of nothing: %+v %v, the source was asked %d times", result, err, gone.timesAsked()-asked)
	}
	// The wait ends with the command's own context. With nothing to dial
	// that is the wait's own error.
	gone.set("", true)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started = time.Now()
	if _, err := registerAll(ctx, value); !errors.Is(err, ErrRestarting) || time.Since(started) > Timeout/2 {
		t.Fatalf("a wait whose context ended: %v after %v", err, time.Since(started))
	}
	// With an address nothing listens at, the context may end the dial
	// before the system has refused it, which is no refusal: whatever the
	// error, it is never that no proxy runs, and it comes with the context.
	gone.set(closedProxy(t), true)
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started = time.Now()
	if _, err := registerAll(ctx, value); err == nil || errors.Is(err, ErrNotListening) || time.Since(started) > Timeout/2 {
		t.Fatalf("a wait whose context ended while it dialled: %v after %v", err, time.Since(started))
	}
	// A session's own proxy says nothing of the kind: nothing listening there
	// fails after one dial, as before, and no other source is asked about it.
	withEnvironment(t, map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": closedProxy(t)})
	found := Locate()
	if len(found) != 2 || !found[0].InSession() {
		t.Fatalf("a session with another proxy on the machine: %+v", found)
	}
	asked = gone.timesAsked()
	started = time.Now()
	if _, err := found[0].Register(context.Background(), value); !errors.Is(err, ErrNotListening) || time.Since(started) > oneDial || gone.timesAsked() != asked {
		t.Fatalf("a session whose proxy is gone: %v after %v, another source asked %d times", err, time.Since(started), gone.timesAsked()-asked)
	}
}

// withDialTimeout sets how long a registration's connection may take to be
// made, for the length of a test.
func withDialTimeout(t *testing.T, timeout time.Duration) {
	t.Helper()
	previous := dialTimeout
	dialTimeout = timeout
	t.Cleanup(func() { dialTimeout = previous })
}

// A connection to the proxy's address that is not made in time means nothing
// listens there, as a refused one does: the address is a loopback one, and
// that is how a port nothing listens on shows where the system is slow to
// refuse. Here the dial is given no time at all, so the error is the dialer's
// own for a dial that did not complete, on every system, although a proxy
// listens.
func TestADialThatRunsOutOfTimeIsNothingListening(t *testing.T) {
	value := []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}}
	fake, server := newFakeProxy(t)
	withDialTimeout(t, -time.Second)
	// A proxy found outside the session's environment: stale state, to the
	// command that asked.
	withEnvironment(t, map[string]string{})
	withSource(t, Source{Name: "runtime", Find: func() (string, bool) { return capabilityURL(server), true }})
	if _, err := registerAll(context.Background(), value); !errors.Is(err, ErrNotListening) {
		t.Fatalf("a dial that ran out of time, outside a session: %v", err)
	}
	// Inside a session the error is the same; it is the command that treats
	// it as a failure there.
	withEnvironment(t, sessionEnvironment(server))
	if _, err := registerAll(context.Background(), value); !errors.Is(err, ErrNotListening) {
		t.Fatalf("a dial that ran out of time, inside a session: %v", err)
	}
	if fake.keyCalls != 0 || fake.posts != 0 {
		t.Fatalf("the proxy was reached %d times by a dial given no time", fake.keyCalls+fake.posts)
	}
	// Given time, the same registration goes through: only the dial failed.
	dialTimeout = 5 * time.Second
	if result, err := registerAll(context.Background(), value); err != nil || result.Added != 1 {
		t.Fatalf("the same registration with time to dial: %+v %v", result, err)
	}

	// Only a dial that timed out is told so: not a call that timed out once
	// the connection stood, not a dial that failed some other way, and not a
	// dial that was cancelled.
	timedOut := &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"a dial that timed out, as the client reports it": {&url.Error{Op: "Post", URL: "http://phase.invalid/v1/inventory/key", Err: &net.OpError{Op: "proxyconnect", Net: "tcp", Err: timedOut}}, true},
		"a dial that timed out":                           {timedOut, true},
		"a read that timed out":                           {&url.Error{Op: "Get", URL: "http://phase.invalid/", Err: &net.OpError{Op: "read", Net: "tcp", Err: context.DeadlineExceeded}}, false},
		"a call that outlived its context":                {&url.Error{Op: "Get", URL: "http://phase.invalid/", Err: context.DeadlineExceeded}, false},
		"a dial that was cancelled":                       {&net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled}, false},
		"a dial that failed for another reason":           {&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}, false},
		"no error":                                        {nil, false},
	} {
		if got := dialTimedOut(c.err); got != c.want {
			t.Errorf("%s: timed out in the dial = %v", name, got)
		}
		if listening := !errors.Is(unanswered(c.err), ErrNotListening); c.err != nil && listening == c.want {
			t.Errorf("%s: taken for nothing listening = %v", name, !listening)
		}
	}
}

// slowRefusals makes a connection to an address nothing listens at fail the
// way it does where the system is slow to refuse, on any system: the refusal
// arrives delay after the dial began, so a dial given less time than that
// runs out of it instead. Every error it returns is the dialer's own.
func slowRefusals(t *testing.T, delay time.Duration) {
	t.Helper()
	previous := controlClient
	controlClient = func(rawProxyURL string, dial, timeout time.Duration) (*http.Client, error) {
		client, err := previous(rawProxyURL, dial, timeout)
		if err != nil {
			return nil, err
		}
		client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			began := time.Now()
			conn, err := (&net.Dialer{Timeout: dial}).DialContext(ctx, network, address)
			if err == nil || !connectionRefused(err) {
				return conn, err
			}
			inTime := dial <= 0 || dial >= delay
			wait := delay
			if !inTime {
				wait = dial
			}
			select {
			case <-ctx.Done():
				return (&net.Dialer{}).DialContext(ctx, network, address)
			case <-time.After(wait - time.Since(began)):
			}
			if inTime {
				return nil, err
			}
			return (&net.Dialer{Timeout: -time.Second}).DialContext(ctx, network, address)
		}
		return client, nil
	}
	t.Cleanup(func() { controlClient = previous })
}

// Where the system takes two seconds to refuse a connection to a port
// nothing listens on, a registration does not wait for the refusal. Stale
// state costs one dial timeout, well under a second, and the wait for a
// proxy that is restarting still ends on time, although each dial it makes
// meanwhile takes its whole timeout.
func TestASlowRefusalIsNotWaitedFor(t *testing.T) {
	value := []Value{{Type: "secret", ID: "x", Value: "sk_" + "live_Q7tZ2mK9pL4vX8rN1wB6yC3dF5hJ0aS"}}
	slowRefusals(t, 2*time.Second)
	if dialTimeout >= Timeout/2 {
		t.Fatalf("the dial timeout is %v: stale state would cost half the registration's time or more", dialTimeout)
	}
	// What one dial that runs out of time costs, with room for a slow machine
	// and still well under the second a refusal would take.
	oneDial := dialTimeout + Timeout/2

	t.Run("stale state costs one dial", func(t *testing.T) {
		// No proxy runs, and it takes one dial to know.
		withEnvironment(t, map[string]string{})
		withSource(t, (&restartingSource{found: closedProxy(t)}).source())
		started := time.Now()
		_, err := registerAll(context.Background(), value)
		if elapsed := time.Since(started); !errors.Is(err, ErrNotListening) || elapsed < dialTimeout*8/10 || elapsed > oneDial {
			t.Fatalf("stale state: %v after %v, want nothing listening after about %v", err, elapsed, dialTimeout)
		}
		// A session whose proxy is gone: the same error as soon.
		withEnvironment(t, map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": closedProxy(t)})
		started = time.Now()
		_, err = Locate()[0].Register(context.Background(), value)
		if elapsed := time.Since(started); !errors.Is(err, ErrNotListening) || elapsed > oneDial {
			t.Fatalf("a session whose proxy is gone: %v after %v", err, elapsed)
		}
	})

	t.Run("a proxy that stays away is waited for no longer", func(t *testing.T) {
		// The wait is Timeout in all, the dials included.
		withEnvironment(t, map[string]string{})
		withSource(t, (&restartingSource{found: closedProxy(t), restarting: true}).source())
		started := time.Now()
		_, err := registerAll(context.Background(), value)
		if elapsed := time.Since(started); !errors.Is(err, ErrRestarting) || elapsed < Timeout*8/10 || elapsed > Timeout+Timeout/4 {
			t.Fatalf("a proxy that stayed away: %v after %v, want a wait of about %v", err, elapsed, Timeout)
		}
	})

	// Here a dial takes more than half the wait, so the second one is cut
	// short where the wait ends: a wait that let it run, or that began
	// counting after the first, would end late. And a dial cut short says
	// nothing of what listens there. The source stops saying its proxy is
	// restarting once that dial is made, as when the proxy came back, or went
	// for good, in that moment: the answer is still that the proxy was not
	// back in time, never that none runs.
	t.Run("the last dial of the wait is cut short", func(t *testing.T) {
		withEnvironment(t, map[string]string{})
		withDialTimeout(t, 600*time.Millisecond)
		var cutShort atomic.Bool
		slow := controlClient
		controlClient = func(rawProxyURL string, dial, timeout time.Duration) (*http.Client, error) {
			if dial < dialTimeout {
				cutShort.Store(true)
			}
			return slow(rawProxyURL, dial, timeout)
		}
		t.Cleanup(func() { controlClient = slow })
		address := closedProxy(t)
		withSource(t, Source{
			Name:       "runtime",
			Find:       func() (string, bool) { return address, true },
			Restarting: func() bool { return !cutShort.Load() },
		})
		started := time.Now()
		_, err := registerAll(context.Background(), value)
		elapsed := time.Since(started)
		if !cutShort.Load() {
			t.Fatalf("no dial was cut short in a wait of %v with dials of %v: %v after %v", Timeout, dialTimeout, err, elapsed)
		}
		if !errors.Is(err, ErrRestarting) || elapsed < Timeout*8/10 || elapsed > Timeout+Timeout/4 {
			t.Fatalf("a wait whose last dial was cut short: %v after %v, want a proxy not back after about %v", err, elapsed, Timeout)
		}
	})

	t.Run("a proxy back after the first dial is registered with", func(t *testing.T) {
		fake, server := newFakeProxy(t)
		withEnvironment(t, map[string]string{})
		away := &restartingSource{found: closedProxy(t), restarting: true}
		withSource(t, away.source())
		back := dialTimeout + 50*time.Millisecond
		go func() {
			time.Sleep(back)
			away.set(capabilityURL(server), true)
		}()
		started := time.Now()
		result, err := registerAll(context.Background(), value)
		if elapsed := time.Since(started); err != nil || result.Added != 1 || fake.posts != 1 || elapsed > Timeout+Timeout/4 {
			t.Fatalf("a proxy back after the first dial: %+v %v after %v", result, err, elapsed)
		}
	})

	t.Run("a refusal within the dial's time is still a refusal", func(t *testing.T) {
		withEnvironment(t, map[string]string{})
		withDialTimeout(t, 400*time.Millisecond)
		slowRefusals(t, 100*time.Millisecond)
		withSource(t, (&restartingSource{found: closedProxy(t)}).source())
		started := time.Now()
		_, err := registerAll(context.Background(), value)
		if elapsed := time.Since(started); !errors.Is(err, ErrNotListening) || elapsed > dialTimeout+Timeout/2 {
			t.Fatalf("a refusal after 100ms: %v after %v", err, elapsed)
		}
	})
}

// A registration says who the registering command is, to the key route and
// with the entries. A command that cannot tell states nothing.
func TestRegistrationStatesTheCommandsOwnIdentity(t *testing.T) {
	fake, server := newFakeProxy(t)
	fake.keyID = "key-one"
	withEnvironment(t, sessionEnvironment(server))
	mine := phaseproxy.NewInventoryIdentity("https://console.test", "org-of-the-command", phaseproxy.InventoryLoginUser, "account-1")
	other := phaseproxy.NewInventoryIdentity("https://console.test", "another-org", phaseproxy.InventoryLoginAgent, "agent-2")
	values := []Value{{Type: "secret", ID: "one", Value: "Kq7mZ2xVw9LpT4nB8rYc3HdF6sJa1Ge5"}}
	register := func(identity phaseproxy.InventoryIdentity) {
		t.Helper()
		found := Locate()
		if len(found) == 0 {
			t.Fatal("no proxy")
		}
		proxy := found[0]
		proxy.Identity = identity
		if result, err := proxy.Register(context.Background(), values); err != nil || result.Added != 1 {
			t.Fatalf("%+v %v", result, err)
		}
	}
	register(mine)
	register(mine)
	register(other)
	register(phaseproxy.InventoryIdentity{})
	if result, err := registerAll(context.Background(), values); err != nil || result.Added != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	// A key is asked for once per identity: each may be handed another.
	if len(fake.asked) != 3 || fake.asked[0].Tenant != mine.Tenant || fake.asked[0].Login != mine.Login || fake.asked[1].Login != other.Login || fake.asked[2].Tenant != "" || fake.asked[2].Login != "" {
		t.Fatalf("the key requests: %+v", fake.asked)
	}
	want := []phaseproxy.InventoryIdentity{mine, mine, other, {}, {}}
	if len(fake.stated) != len(want) {
		t.Fatalf("%d registrations", len(fake.stated))
	}
	for at, stated := range fake.stated {
		if stated.Tenant != want[at].Tenant || stated.Login != want[at].Login || stated.KeyID != "key-one" {
			t.Fatalf("registration %d stated %+v", at, stated)
		}
	}
	for _, body := range fake.bodies {
		if bytes.Contains(body, []byte("capability")) || bytes.Contains(body, []byte("Kq7mZ2xVw9LpT4nB8rYc3HdF6sJa1Ge5")) {
			t.Fatalf("a registration carries more than hashes and who the command is: %s", body)
		}
	}
}

// A proxy that no longer uses the key a command holds refuses its entries:
// the command fetches the key again and registers again, once.
func TestRegistrationFetchesTheKeyAgainWhenTheProxysChanged(t *testing.T) {
	fake, server := newFakeProxy(t)
	fake.keyID = "key-one"
	withEnvironment(t, sessionEnvironment(server))
	values := []Value{{Type: "secret", ID: "one", Value: "Kq7mZ2xVw9LpT4nB8rYc3HdF6sJa1Ge5"}}
	if result, err := registerAll(context.Background(), values); err != nil || result.Added != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	fake.mu.Lock()
	fake.keyID = "key-two"
	fake.mu.Unlock()
	if result, err := registerAll(context.Background(), values); err != nil || result.Added != 1 {
		t.Fatalf("after the proxy's key changed: %+v %v", result, err)
	}
	fake.mu.Lock()
	if fake.keyCalls != 2 || len(fake.stated) != 2 || fake.stated[1].KeyID != "key-two" {
		t.Fatalf("%d key requests, registrations %+v", fake.keyCalls, fake.stated)
	}
	calls := fake.keyCalls
	fake.mu.Unlock()
	// Nothing changed since: the key it holds is used, and not asked for again.
	if result, err := registerAll(context.Background(), values); err != nil || result.Added != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.keyCalls != calls || fake.posts != 4 {
		t.Fatalf("%d more key requests, %d posts", fake.keyCalls-calls, fake.posts)
	}
}

// registerAll registers values with every proxy Locate finds and returns what
// the first of them came to.
func registerAll(ctx context.Context, values []Value) (Result, error) {
	var (
		result Result
		failed error
	)
	for index, proxy := range Locate() {
		registered, err := proxy.Register(ctx, values)
		if index == 0 {
			result, failed = registered, err
		}
	}
	return result, failed
}
