package aiproxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
)

func TestDenialAuditSpoolRetriesAcrossProxyRestart(t *testing.T) {
	var unavailable atomic.Bool
	unavailable.Store(true)
	var calls atomic.Int32
	var mu sync.Mutex
	var eventIDs []string
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var batch agentapi.EventBatch
		_ = json.Unmarshal(body, &batch)
		mu.Lock()
		for _, event := range batch.Events {
			eventIDs = append(eventIDs, event.EventID)
		}
		mu.Unlock()
		calls.Add(1)
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"temporary","message":"retry","retryable":true,"details":{}}}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	spoolDirectory := t.TempDir()
	event := agentapi.Event{
		EventID: "event-durable-denial", CreatedAt: time.Now().UTC(), GrantID: "grant-1",
		EventType: "request", Protocol: "http", Method: http.MethodGet, Host: "api.example.test",
		ProxyDecision: "block", Outcome: "denied", Reason: "matched_connection_route",
	}

	stateOne, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "spool-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	bufferOne, err := newEventBuffer(stateOne, 10*time.Millisecond, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	bufferOne.Emit(event)
	waitForAtomic(t, &calls, 1)
	bufferOne.Stop()
	stateOne.destroy()

	files := spoolJSONFiles(t, spoolDirectory)
	if len(files) != 1 {
		t.Fatalf("durable spool files=%d, want 1", len(files))
	}
	info, err := os.Stat(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("spool mode=%#o, want 0600", info.Mode().Perm())
	}
	payload, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if stringContainsAny(string(payload), "spool-runtime-capability", durableTestToken()) {
		t.Fatalf("spool leaked credential: %s", payload)
	}

	unavailable.Store(false)
	stateTwo, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "spool-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	bufferTwo, err := newEventBuffer(stateTwo, 10*time.Millisecond, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	waitForAtomic(t, &calls, 2)
	bufferTwo.Stop()
	stateTwo.destroy()
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 0 {
		t.Fatalf("delivered spool retained %d files", len(files))
	}
	mu.Lock()
	defer mu.Unlock()
	seen := 0
	for _, id := range eventIDs {
		if id == event.EventID {
			seen++
		}
	}
	if seen < 2 {
		t.Fatalf("event ID was not replayed idempotently: %v", eventIDs)
	}
}

// Events go to the Console with the envelope of the run that recorded them,
// and wait on disk in a folder of that run's own: a proxy that starts later,
// under another label, neither sends nor disturbs what an earlier run left.
func TestEventsCarryTheirRunAndAreSpooledPerRun(t *testing.T) {
	type sent struct {
		route string
		body  map[string]any
	}
	var unavailable atomic.Bool
	var calls atomic.Int32
	var mu sync.Mutex
	var batches []sent
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.Contains(strings.ToLower(name), "session") {
				t.Errorf("the events call sent the header %s", name)
			}
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		batches = append(batches, sent{route: r.Method + " " + r.URL.Path, body: body})
		mu.Unlock()
		calls.Add(1)
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"schemaVersion":1,"batchId":"batch","accepted":1,"duplicates":0}`))
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	spoolDirectory := t.TempDir()
	start := func(run string) (*runtimeState, *eventBuffer) {
		t.Helper()
		session := emptyProxySession(t, client)
		session.Envelope.Run, session.Config.Run = run, run
		session.Envelope.HarnessLabel = "claude-code"
		session.Envelope.Client = agentapi.ClientCapabilities{Name: "phase-cli", Version: "test", SupportedSchemaVersions: []int{1}}
		state, err := newRuntimeStateWithCapability(session, "run-spool-capability")
		if err != nil {
			t.Fatal(err)
		}
		buffer, err := newEventBuffer(state, 10*time.Millisecond, spoolDirectory, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return state, buffer
	}
	denial := func(id string) agentapi.Event {
		return agentapi.Event{
			EventID: id, CreatedAt: time.Now().UTC(), GrantID: "grant-1", EventType: "request", Protocol: "http",
			Method: http.MethodGet, Host: "api.example.test", ProxyDecision: "block", Outcome: "denied", Reason: "matched_connection_route",
		}
	}

	// The first run cannot reach the Console: its denial waits on disk.
	unavailable.Store(true)
	stateOne, bufferOne := start("run-of-the-first-start")
	bufferOne.Emit(denial("event-of-the-first-run"))
	waitForAtomic(t, &calls, 1)
	if err := bufferOne.Stop(); err == nil {
		t.Fatal("a run that could not send its last events stopped without saying so")
	}
	stateOne.destroy()
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 1 {
		t.Fatalf("the first run left %d spooled events, want 1", len(files))
	}

	// A later start sends its own events, under its own label, and leaves the
	// first run's where they are.
	unavailable.Store(false)
	mu.Lock()
	batches = nil
	mu.Unlock()
	before := calls.Load()
	stateTwo, bufferTwo := start("run-of-a-later-start")
	bufferTwo.Emit(denial("event-of-the-later-run"))
	waitForAtomic(t, &calls, before+1)
	if err := bufferTwo.Stop(); err != nil {
		t.Fatal(err)
	}
	stateTwo.destroy()
	mu.Lock()
	later := append([]sent(nil), batches...)
	batches = nil
	mu.Unlock()
	for _, batch := range later {
		client, _ := batch.body["client"].(map[string]any)
		events, _ := batch.body["events"].([]any)
		batchID, _ := batch.body["batchId"].(string)
		if batch.route != "POST /service/public/v1/agents/runtime/events/" || batch.body["schemaVersion"] != float64(1) ||
			batch.body["run"] != "run-of-a-later-start" || batch.body["workflowId"] != "workflow-test" || batch.body["harnessLabel"] != "claude-code" ||
			client["name"] != "phase-cli" || !strings.HasPrefix(batchID, "batch-") || len(events) != 1 ||
			events[0].(map[string]any)["eventId"] != "event-of-the-later-run" {
			t.Fatalf("events call = %s %v", batch.route, batch.body)
		}
		for member := range batch.body {
			if strings.Contains(strings.ToLower(member), "session") {
				t.Fatalf("events call carries %q", member)
			}
		}
	}
	if len(later) == 0 {
		t.Fatal("the later run sent nothing")
	}
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 1 {
		t.Fatalf("after the later run %d events are spooled, want the first run's one", len(files))
	}

	// Only the run that recorded an event sends it: the same label finds it.
	before = calls.Load()
	stateAgain, bufferAgain := start("run-of-the-first-start")
	waitForAtomic(t, &calls, before+1)
	if err := bufferAgain.Stop(); err != nil {
		t.Fatal(err)
	}
	stateAgain.destroy()
	mu.Lock()
	defer mu.Unlock()
	if len(batches) == 0 || batches[0].body["run"] != "run-of-the-first-start" ||
		batches[0].body["events"].([]any)[0].(map[string]any)["eventId"] != "event-of-the-first-run" {
		t.Fatalf("the first run's event was sent as %v", batches)
	}
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 0 {
		t.Fatalf("a delivered event stayed spooled: %d files", len(files))
	}
}

func TestLockdownUnboundCONNECTEmitsDurableEventWithPort(t *testing.T) {
	const runtimeCapability = "runtime-connect-capability"
	batches := make(chan agentapi.EventBatch, 1)
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A lockdown refusal also reads the preset list in the background.
		if !strings.HasSuffix(r.URL.Path, "/runtime/events/") {
			http.NotFound(w, r)
			return
		}
		var batch agentapi.EventBatch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Errorf("decode event batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		batches <- batch
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), runtimeCapability)
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	spoolDirectory := t.TempDir()
	events, err := newEventBuffer(state, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}

	proxy := &httpProxy{state: state, lockdown: true, events: events}
	request := httptest.NewRequest(http.MethodConnect, "http://proxy.invalid", nil)
	request.Host = "ssmmessages.eu-central-1.amazonaws.com:8443"
	setProxyCapability(request, runtimeCapability)
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("CONNECT status=%d body=%s", response.Code, response.Body.String())
	}
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 1 {
		t.Fatalf("durable CONNECT denial spool files=%d, want 1", len(files))
	}
	if err := events.Stop(); err != nil {
		t.Fatal(err)
	}

	select {
	case batch := <-batches:
		if len(batch.Events) != 1 {
			t.Fatalf("events=%d, want 1", len(batch.Events))
		}
		event := batch.Events[0]
		if event.Method != http.MethodConnect || event.Host != "ssmmessages.eu-central-1.amazonaws.com" || event.Port != 8443 {
			t.Fatalf("CONNECT destination event=%+v", event)
		}
		if event.ProxyDecision != "block" || event.Outcome != "denied" || event.Reason != "lockdown_unbound_host" || event.StatusCode != http.StatusForbidden {
			t.Fatalf("CONNECT denial event=%+v", event)
		}
		encoded, marshalErr := json.Marshal(batch)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if stringContainsAny(string(encoded), runtimeCapability, durableTestToken()) {
			t.Fatalf("CONNECT denial event leaked credentials: %s", encoded)
		}
	case <-time.After(time.Second):
		t.Fatal("CONNECT denial event was not shipped")
	}
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 0 {
		t.Fatalf("acknowledged CONNECT denial retained %d spool files", len(files))
	}
}

func TestSafeEventDetailPreservesRedactedAWSSigV4Failure(t *testing.T) {
	const failure = "missing_authorization"
	detail := safeEventDetail(map[string]any{"aws_sigv4_failure": failure}, nil)
	if got := detail["aws_sigv4_failure"]; got != failure {
		t.Fatalf("AWS SigV4 failure detail=%v", detail)
	}
	for _, unsafe := range []string{failure + "\nsecret", strings.Repeat("x", 65)} {
		if detail := safeEventDetail(map[string]any{"aws_sigv4_failure": unsafe}, nil); len(detail) != 0 {
			t.Fatalf("unsafe AWS SigV4 failure detail survived: %v", detail)
		}
	}
	if detail := safeEventDetail(map[string]any{"aws_sigv4_failure": failure}, []string{failure}); len(detail) != 0 {
		t.Fatalf("credential-shaped AWS SigV4 failure detail survived: %v", detail)
	}
}

func waitForAtomic(t *testing.T, value *atomic.Int32, minimum int32) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for value.Load() < minimum && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if value.Load() < minimum {
		t.Fatalf("calls=%d, want at least %d", value.Load(), minimum)
	}
}

func spoolJSONFiles(t *testing.T, root string) []string {
	t.Helper()
	var result []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && filepath.Ext(path) == ".json" {
			result = append(result, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func stringContainsAny(value string, candidates ...string) bool {
	for _, candidate := range candidates {
		if candidate != "" && len(candidate) <= len(value) {
			for index := 0; index+len(candidate) <= len(value); index++ {
				if value[index:index+len(candidate)] == candidate {
					return true
				}
			}
		}
	}
	return false
}

func TestRequestFieldsOfADenialAreRedactedInsteadOfStoppingTheProxy(t *testing.T) {
	var mu sync.Mutex
	var received []agentapi.Event
	var calls atomic.Int32
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var batch agentapi.EventBatch
		_ = json.Unmarshal(body, &batch)
		mu.Lock()
		received = append(received, batch.Events...)
		mu.Unlock()
		calls.Add(1)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "spool-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	buffer, err := newEventBuffer(state, 10*time.Millisecond, t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer buffer.Stop()

	// A refused request's method, path and authority are its sender's to
	// choose, and a credential-shaped value there must neither be recorded nor
	// take the proxy down.
	buffer.Emit(agentapi.Event{
		EventID: "event-denial", CreatedAt: time.Now().UTC(), EventType: "request", Protocol: "http",
		Method: "G\x00ET", Host: "ghp_forgedhost0123456789abcdef", Path: "/AKIA0123456789ABCDEF/spool-capability",
		ProxyDecision: "block", Outcome: "denied", Reason: "lockdown_unbound_host",
	})
	waitForAtomic(t, &calls, 1)
	select {
	case err := <-state.fatal:
		t.Fatalf("a refused request stopped the proxy: %v", err)
	default:
	}
	mu.Lock()
	defer mu.Unlock()
	// A durable event may be re-sent from the spool on a later tick before its
	// acknowledgement lands; delivery is idempotent by EventID, so every copy
	// must carry the redacted fields and none the original ones.
	delivered := 0
	for _, event := range received {
		if event.EventID != "event-denial" {
			t.Fatalf("unexpected event delivered: %+v", event)
		}
		delivered++
		if event.Method != "UNKNOWN" || event.Host != "redacted.invalid" || event.Path != "/redacted" || event.ProxyDecision != "block" {
			t.Fatalf("request fields were not redacted: %+v", event)
		}
	}
	if delivered == 0 {
		t.Fatal("the denial was not delivered")
	}
}

func TestRedactRequestFieldsMirrorsConsoleFieldRules(t *testing.T) {
	secrets := []string{"live-secret-value"}
	long := strings.Repeat("a", 513)
	for name, tc := range map[string]struct {
		in   agentapi.Event
		want agentapi.Event
	}{
		"clean request is untouched": {
			in:   agentapi.Event{Method: "GET", Host: "api.example.test", Path: "/repos/o/r"},
			want: agentapi.Event{Method: "GET", Host: "api.example.test", Path: "/repos/o/r"},
		},
		"token method characters and length": {
			in:   agentapi.Event{Method: "GET!", Host: "api.example.test", Path: "/"},
			want: agentapi.Event{Method: "UNKNOWN", Host: "api.example.test", Path: "/"},
		},
		"over-long method": {
			in:   agentapi.Event{Method: strings.Repeat("M", 33), Host: "api.example.test", Path: "/"},
			want: agentapi.Event{Method: "UNKNOWN", Host: "api.example.test", Path: "/"},
		},
		"empty method and host": {
			in:   agentapi.Event{Method: "", Host: "", Path: "/"},
			want: agentapi.Event{Method: "UNKNOWN", Host: "redacted.invalid", Path: "/"},
		},
		"over-long host and control character": {
			in:   agentapi.Event{Method: "GET", Host: long, Path: "/a\x01b"},
			want: agentapi.Event{Method: "UNKNOWN"[:0] + "GET", Host: "redacted.invalid", Path: "/redacted"},
		},
		"credential-shaped and secret-bearing fields": {
			in:   agentapi.Event{Method: "GET", Host: "ghp_forged0123456789abcdefghij", Path: "/AKIA0123456789ABCDEF/live-secret-value"},
			want: agentapi.Event{Method: "GET", Host: "redacted.invalid", Path: "/redacted"},
		},
		"over-long path": {
			in:   agentapi.Event{Method: "GET", Host: "api.example.test", Path: "/" + strings.Repeat("p", 4096)},
			want: agentapi.Event{Method: "GET", Host: "api.example.test", Path: "/redacted"},
		},
	} {
		event := tc.in
		redactRequestFields(&event, secrets, (*leakGuard)(nil).holdsRegistered)
		if event.Method != tc.want.Method || event.Host != tc.want.Host || event.Path != tc.want.Path {
			t.Fatalf("%s: got method=%q host=%q path=%q, want method=%q host=%q path=%q", name, event.Method, event.Host, event.Path, tc.want.Method, tc.want.Host, tc.want.Path)
		}
	}
}

func TestPublicPostgresUsernameDoesNotFailAuditRedaction(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, map[string]any{
		"schemaVersion": 1, "run": testRun,
		"configGeneration": 1, "configEnv": map[string]string{},
		"connections": []any{map[string]any{
			"grantId": "grant-pg", "connectionId": "pg", "credentialId": "pg-cred", "serviceType": "postgres", "protocol": "postgres",
			"hosts":       []any{map[string]any{"match": "exact", "value": "database.internal", "port": 5432}},
			"injection":   map[string]any{"action": "pg_handshake", "valueFrom": map[string]any{"source": "credential", "fields": map[string]string{"username": "username", "password": "password"}}},
			"identifiers": map[string]string{"username": "postgres"}, "decoyMaterial": map[string]string{"password": "decoy-db-password"}, "agentEnv": map[string]string{},
			"secretMaterial": map[string]string{"username": "postgres", "password": "live-db-password-0123456789"},
		}},
	}, "public-username-runtime")
	defer state.destroy()
	spoolDirectory := t.TempDir()
	events, err := newEventBuffer(state, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Stop()
	snapshot, err := state.protocolBinding("grant-pg", "postgres")
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.release()
	(&protocolAdapters{state: state, events: events}).emitProtocolEvent(snapshot.binding, "postgres", "AUTH", "error", "error", "upstream_unavailable")
	if err := state.availability(); err != nil {
		t.Fatalf("a PostgreSQL error event stopped the runtime: %v", err)
	}
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 1 {
		t.Fatalf("PostgreSQL error event spool files=%d, want 1", len(files))
	}
	for _, secret := range state.eventSecrets() {
		if secret == "postgres" {
			t.Fatal("public username is treated as secret material")
		}
	}
}

// repeatBuffer is an event buffer on a clock the test moves. It ships to a
// Console that records what it is sent, and only when it stops.
func repeatBuffer(t *testing.T) (*eventBuffer, *testClock, func() []agentapi.Event) {
	t.Helper()
	client, shipped := eventConsole(t)
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "repeat-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(state.destroy)
	buffer, err := newEventBuffer(state, time.Hour, t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buffer.Stop() })
	clock := &testClock{now: time.Now()}
	buffer.clock = clock.Now
	return buffer, clock, shipped
}

// recordEveryEvent puts an event buffer on a clock that moves on by the repeat
// window each time it is read, so every event is the first of its kind. It is
// for a test that reads the event of each of several calls of one kind.
func recordEveryEvent(buffer *eventBuffer) {
	clock := &testClock{now: time.Now()}
	buffer.clock = func() time.Time {
		clock.advance(eventRepeatWindow)
		return clock.Now()
	}
}

// An Agent in a loop makes the same kind of call thousands of times. The first
// is recorded; the rest are counted for ten minutes, and the next one recorded
// says how many there were.
func TestACallOfAKindAlreadyRecordedIsCountedNotRecorded(t *testing.T) {
	buffer, clock, shipped := repeatBuffer(t)
	call := func(id, path string, status int) string {
		return buffer.Emit(agentapi.Event{
			EventID: id, CreatedAt: time.Now().UTC(), GrantID: "grant-1", EventType: "request", Protocol: "http",
			Method: http.MethodGet, Host: "api.example.test", Port: 443, Path: path, StatusCode: status,
			LatencyMS: int64(len(path)), BytesOut: int64(status), ProxyDecision: "allow", Outcome: "ok", Reason: "connection_allowed",
		})
	}
	// The first call of a kind is recorded, and the ID handed back is its own.
	if got := call("event-first", "/v1/items/1", http.StatusOK); got != "event-first" {
		t.Fatalf("the first call of a kind was handed %q", got)
	}
	// The same kind again, whatever its path, timing or size, and whichever
	// status of the same hundred the service gave: the ID handed back is that
	// of the recorded event which stands for it.
	for index, path := range []string{"/v1/items/2", "/v1/items/3", "/v1/other"} {
		if got := call(fmt.Sprintf("event-counted-%d", index), path, http.StatusOK+index); got != "event-first" {
			t.Fatalf("a repeated call was handed %q, want the recorded event", got)
		}
	}
	clock.advance(eventRepeatWindow - time.Second)
	if got := call("event-late", "/v1/items/4", http.StatusNoContent); got != "event-first" {
		t.Fatalf("a call inside the window was handed %q", got)
	}
	// A call the service refuses is a kind of its own: it is recorded, so the
	// first refusal after calls that worked is not hidden among them.
	if got := call("event-refused", "/v1/items/4", http.StatusNotFound); got != "event-refused" {
		t.Fatalf("a call the service refused was handed %q", got)
	}
	// Ten minutes after the recorded one the next is recorded, and the window
	// starts again with it.
	clock.advance(time.Second)
	if got := call("event-second", "/v1/items/5", http.StatusOK); got != "event-second" {
		t.Fatalf("the first call after the window was handed %q", got)
	}
	if got := call("event-after", "/v1/items/6", http.StatusOK); got != "event-second" {
		t.Fatalf("a call after the second recorded one was handed %q", got)
	}
	if err := buffer.Stop(); err != nil {
		t.Fatal(err)
	}
	events := shipped()
	if len(events) != 3 || events[0].EventID != "event-first" || events[1].EventID != "event-refused" || events[2].EventID != "event-second" {
		t.Fatalf("shipped events = %+v, want the three recorded ones", events)
	}
	if _, present := events[0].Detail["repeats"]; present {
		t.Fatalf("the first event of a kind says it was repeated: %+v", events[0].Detail)
	}
	// Four were counted between the two. The one counted after the second is
	// lost with the proxy.
	if events[2].Detail["repeats"] != float64(4) || events[2].Path != "/v1/items/5" {
		t.Fatalf("the second recorded event of the kind = %+v, want its own request and repeats 4", events[2])
	}
}

// Calls arrive on many connections at once. However they interleave, one event
// of the kind is recorded and every call is handed its ID.
func TestCallsOfAKindMadeAtOnceRecordOneEvent(t *testing.T) {
	buffer, clock, shipped := repeatBuffer(t)
	const callers, calls = 16, 25
	handed := make(chan string, callers*calls)
	var group sync.WaitGroup
	for caller := 0; caller < callers; caller++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for call := 0; call < calls; call++ {
				handed <- buffer.Emit(agentapi.Event{
					EventID: fmt.Sprintf("event-%d-%d", caller, call), CreatedAt: time.Now().UTC(), GrantID: "grant-1",
					EventType: "request", Protocol: "http", Method: http.MethodGet, Host: "api.example.test",
					Path: fmt.Sprintf("/v1/items/%d", call), ProxyDecision: "allow", Outcome: "ok", Reason: "connection_allowed",
				})
			}
		}()
	}
	group.Wait()
	close(handed)
	ids := map[string]int{}
	for id := range handed {
		ids[id]++
	}
	if len(ids) != 1 {
		t.Fatalf("calls of one kind were handed %d different event IDs", len(ids))
	}
	clock.advance(eventRepeatWindow)
	if got := buffer.Emit(agentapi.Event{
		EventID: "event-after", CreatedAt: time.Now().UTC(), GrantID: "grant-1", EventType: "request", Protocol: "http",
		Method: http.MethodGet, Host: "api.example.test", ProxyDecision: "allow", Outcome: "ok", Reason: "connection_allowed",
	}); got != "event-after" {
		t.Fatalf("the call after the window was handed %q", got)
	}
	if err := buffer.Stop(); err != nil {
		t.Fatal(err)
	}
	events := shipped()
	if len(events) != 2 || ids[events[0].EventID] != callers*calls || events[1].Detail["repeats"] != float64(callers*calls-1) {
		t.Fatalf("shipped events = %+v, want the one recorded and the one after the window with repeats %d", events, callers*calls-1)
	}
}

// A kind is who called what and what the proxy did with it. Anything else an
// event carries differs from call to call without making a new kind.
func TestWhatMakesTwoCallsTheSameKind(t *testing.T) {
	buffer, _, _ := repeatBuffer(t)
	base := func() agentapi.Event {
		return agentapi.Event{
			EventID: "event-base", CreatedAt: time.Now().UTC(), GrantID: "grant-1", EventType: "request", Protocol: "http",
			Method: http.MethodPost, Host: "api.example.test", Port: 443, Path: "/v1/items", StatusCode: http.StatusForbidden,
			ProxyDecision: "ask", Outcome: "denied", Reason: "agent_access_policy_ask",
			Detail: map[string]any{"connectionId": "connection-1", "class": "create", "operation": "CreateItem", "path": "/v1/items"},
		}
	}
	if got := buffer.Emit(base()); got != "event-base" {
		t.Fatalf("the first event was handed %q", got)
	}
	for name, change := range map[string]func(*agentapi.Event){
		"path":       func(event *agentapi.Event) { event.Path, event.Detail["path"] = "/v1/items/9", "/v1/items/9" },
		"status":     func(event *agentapi.Event) { event.StatusCode = http.StatusNotFound },
		"latency":    func(event *agentapi.Event) { event.LatencyMS = 1200 },
		"bytes":      func(event *agentapi.Event) { event.BytesIn, event.BytesOut = 10, 2048 },
		"created at": func(event *agentapi.Event) { event.CreatedAt = event.CreatedAt.Add(time.Minute) },
	} {
		event := base()
		event.EventID = "event-same-" + strings.ReplaceAll(name, " ", "-")
		change(&event)
		if got := buffer.Emit(event); got != "event-base" {
			t.Errorf("another %s made a new kind of call: handed %q", name, got)
		}
	}
	for name, change := range map[string]func(*agentapi.Event){
		"event type":    func(event *agentapi.Event) { event.EventType = "session" },
		"grant":         func(event *agentapi.Event) { event.GrantID = "grant-2" },
		"host":          func(event *agentapi.Event) { event.Host = "uploads.example.test" },
		"method":        func(event *agentapi.Event) { event.Method = http.MethodPut },
		"decision":      func(event *agentapi.Event) { event.ProxyDecision = "block" },
		"outcome":       func(event *agentapi.Event) { event.Outcome = "error" },
		"status class":  func(event *agentapi.Event) { event.StatusCode = http.StatusBadGateway },
		"reason":        func(event *agentapi.Event) { event.Reason = "agent_access_policy_blocked" },
		"class":         func(event *agentapi.Event) { event.Detail["class"] = "update" },
		"operation":     func(event *agentapi.Event) { event.Detail["operation"] = "DeleteItem" },
		"no operation":  func(event *agentapi.Event) { delete(event.Detail, "operation") },
		"connection ID": func(event *agentapi.Event) { event.Detail["connectionId"] = "connection-2" },
	} {
		event := base()
		event.EventID = "event-other-" + strings.ReplaceAll(name, " ", "-")
		change(&event)
		if got := buffer.Emit(event); got != event.EventID {
			t.Errorf("another %s was counted as the same kind of call: handed %q", name, got)
		}
	}
}

// A refusal is kept on disk until the Console has it. One of a kind already
// recorded is not written there, and the count the next one carries is still
// on it when it comes back from the disk.
func TestARepeatedRefusalIsSpooledOnceAndItsCountSurvivesTheSpool(t *testing.T) {
	var unavailable atomic.Bool
	unavailable.Store(true)
	var mu sync.Mutex
	delivered := map[string]agentapi.Event{}
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"temporary","message":"retry","retryable":true,"details":{}}}`))
			return
		}
		var batch agentapi.EventBatch
		_ = json.NewDecoder(r.Body).Decode(&batch)
		mu.Lock()
		for _, event := range batch.Events {
			delivered[event.EventID] = event
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	spoolDirectory := t.TempDir()
	stateOne, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "spool-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	bufferOne, err := newEventBuffer(stateOne, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	clock := &testClock{now: time.Now()}
	bufferOne.clock = clock.Now
	refuse := func(id, path string) string {
		return bufferOne.Emit(agentapi.Event{
			EventID: id, CreatedAt: time.Now().UTC(), EventType: "request", Protocol: "http", Method: http.MethodGet,
			Host: "unbound.example.test", Port: 443, Path: path, StatusCode: http.StatusForbidden,
			ProxyDecision: "block", Outcome: "denied", Reason: "lockdown_unbound_host",
		})
	}
	if got := refuse("event-refused", "/a"); got != "event-refused" {
		t.Fatalf("the first refusal was handed %q", got)
	}
	for index := 0; index < 3; index++ {
		if got := refuse(fmt.Sprintf("event-counted-%d", index), "/b"); got != "event-refused" {
			t.Fatalf("a repeated refusal was handed %q, want the recorded event", got)
		}
	}
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 1 {
		t.Fatalf("four refusals of one kind spooled %d events, want 1", len(files))
	}
	clock.advance(eventRepeatWindow)
	if got := refuse("event-refused-again", "/c"); got != "event-refused-again" {
		t.Fatalf("the first refusal after the window was handed %q", got)
	}
	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 2 {
		t.Fatalf("spooled events = %d, want the two recorded ones", len(files))
	}
	// The Console is away, so both stay on disk when the proxy stops.
	if err := bufferOne.Stop(); err == nil {
		t.Fatal("stopping with the Console away reported nothing")
	}
	stateOne.destroy()

	unavailable.Store(false)
	stateTwo, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "spool-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer stateTwo.destroy()
	bufferTwo, err := newEventBuffer(stateTwo, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := bufferTwo.Stop(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(delivered) != 2 {
		t.Fatalf("delivered events = %+v, want the two recorded ones", delivered)
	}
	if _, present := delivered["event-refused"].Detail["repeats"]; present {
		t.Fatalf("the first refusal says it was repeated: %+v", delivered["event-refused"])
	}
	if again := delivered["event-refused-again"]; again.Detail["repeats"] != float64(3) || again.Path != "/c" {
		t.Fatalf("the refusal after the window = %+v, want repeats 3", again)
	}
}

func TestSafeEventDetailKeepsTheRepeatCount(t *testing.T) {
	// From the proxy it is an int; back from the spool it is a float.
	for _, count := range []any{7, float64(7)} {
		if detail := safeEventDetail(map[string]any{"repeats": count}, nil); detail["repeats"] != 7 {
			t.Fatalf("repeats %T came back as %v", count, detail)
		}
	}
	for _, unsafe := range []any{"7", 7.5, float64(-1), true} {
		if detail := safeEventDetail(map[string]any{"repeats": unsafe}, nil); len(detail) != 0 {
			t.Fatalf("repeats %v survived: %v", unsafe, detail)
		}
	}
}

// Leak protection paces its own events and each one names placeholders the
// others did not, so none is counted in place of being recorded.
func TestLeakProtectionEventsAreAlwaysRecorded(t *testing.T) {
	buffer, _, shipped := repeatBuffer(t)
	for index := 0; index < 3; index++ {
		id := fmt.Sprintf("event-leak-%d", index)
		got := buffer.Emit(agentapi.Event{
			EventID: id, CreatedAt: time.Now().UTC(), EventType: leakEventType, Protocol: "http", Method: http.MethodPost,
			Host: "api.anthropic.com", Port: 443, Path: "/v1/messages", ProxyDecision: "allow", Outcome: outcomeCensored,
			Reason: leakReasonFound, Detail: map[string]any{"mode": leakModeCensor, "placeholderCount": 1},
		})
		if got != id {
			t.Fatalf("leak protection event %d was handed %q", index, got)
		}
	}
	if err := buffer.Stop(); err != nil {
		t.Fatal(err)
	}
	events := shipped()
	if len(events) != 3 {
		t.Fatalf("shipped %d leak protection events, want 3", len(events))
	}
	for _, event := range events {
		if _, present := event.Detail["repeats"]; present {
			t.Fatalf("a leak protection event carries a repeat count: %+v", event)
		}
	}
}

// The kinds remembered are bounded: an Agent that calls a new host each time
// cannot grow the memory without end.
func TestRememberedKindsOfCallAreBounded(t *testing.T) {
	var repeats eventRepeats
	start := time.Now()
	kind := func(index int) eventKind {
		return eventKind{eventType: "request", host: fmt.Sprintf("host-%d.example.test", index), method: http.MethodGet}
	}
	for index := 0; index < maxEventKinds; index++ {
		if record, _, _ := repeats.note(kind(index), fmt.Sprintf("event-%d", index), start.Add(time.Duration(index)*time.Millisecond)); !record {
			t.Fatalf("the first call of kind %d was not recorded", index)
		}
	}
	// Full, and no window has ended: a new kind takes the place of the one
	// recorded longest ago.
	soon := start.Add(time.Minute)
	repeats.note(kind(maxEventKinds), "event-new", soon)
	if len(repeats.kinds) != maxEventKinds {
		t.Fatalf("remembered kinds = %d, want %d", len(repeats.kinds), maxEventKinds)
	}
	if _, kept := repeats.kinds[kind(0)]; kept {
		t.Fatal("the kind recorded longest ago was kept")
	}
	if _, kept := repeats.kinds[kind(1)]; !kept {
		t.Fatal("a kind other than the oldest was forgotten")
	}
	// A kind that is still remembered is counted; the forgotten one is
	// recorded again when it comes back.
	if record, _, recordedID := repeats.note(kind(2), "event-2-again", soon); record || recordedID != "event-2" {
		t.Fatalf("a remembered kind: record=%v recorded event %q", record, recordedID)
	}
	if record, _, _ := repeats.note(kind(0), "event-0-again", soon); !record {
		t.Fatal("a forgotten kind was not recorded when it came back")
	}
	// Once windows have ended, every kind whose window ended goes together.
	later := soon.Add(eventRepeatWindow)
	repeats.note(kind(-1), "event-later", later)
	if len(repeats.kinds) != 1 {
		t.Fatalf("remembered kinds after every window ended = %d, want 1", len(repeats.kinds))
	}
}

// An allowed call's event is dropped when the queue to the Console is full.
// It does not then stand for its kind for ten minutes: the next call of the
// kind is recorded, and counts the dropped ones.
func TestADroppedEventDoesNotStandForItsKind(t *testing.T) {
	client, _ := eventConsole(t)
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "queue-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	// Nothing reads this queue, and it holds one event.
	buffer := &eventBuffer{state: state, input: make(chan agentapi.Event, 1)}
	allow := func(id, host string) string {
		return buffer.Emit(agentapi.Event{
			EventID: id, CreatedAt: time.Now().UTC(), GrantID: "grant-1", EventType: "request", Protocol: "http",
			Method: http.MethodGet, Host: host, ProxyDecision: "allow", Outcome: "ok", Reason: "connection_allowed",
		})
	}
	allow("event-filling", "other.example.test")
	for _, id := range []string{"event-dropped-1", "event-dropped-2"} {
		if got := allow(id, "api.example.test"); got != id {
			t.Fatalf("a dropped event was handed %q", got)
		}
	}
	if queued := <-buffer.input; queued.EventID != "event-filling" {
		t.Fatalf("queued event = %+v", queued)
	}
	if got := allow("event-recorded", "api.example.test"); got != "event-recorded" {
		t.Fatalf("the call after the dropped ones was handed %q", got)
	}
	if queued := <-buffer.input; queued.EventID != "event-recorded" || queued.Detail["repeats"] != 2 {
		t.Fatalf("queued event = %+v, want repeats 2", queued)
	}
	if got := allow("event-counted", "api.example.test"); got != "event-recorded" {
		t.Fatalf("a call of the recorded kind was handed %q", got)
	}
}

// A refusal tells the client the ID of its event. When the event is one of a
// kind already recorded, the ID is that of the recorded event, which is the
// row a human will find in the Console.
func TestARefusalOfAKindAlreadyRecordedNamesTheRecordedEvent(t *testing.T) {
	const runtimeCapability = "runtime-repeat-capability"
	client, shipped := eventConsole(t)
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), runtimeCapability)
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	events, err := newEventBuffer(state, time.Hour, t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Stop()
	clock := &testClock{now: time.Now()}
	events.clock = clock.Now
	proxy := &httpProxy{state: state, lockdown: true, events: events}
	refused := func(path string) string {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "http://unbound.example.test"+path, nil)
		setProxyCapability(request, runtimeCapability)
		response := httptest.NewRecorder()
		proxy.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden || response.Header().Get("X-Phase-Error-Code") != "unbound_host_blocked" {
			t.Fatalf("GET %s: status=%d code=%s", path, response.Code, response.Header().Get("X-Phase-Error-Code"))
		}
		return response.Header().Get(eventIDHeader)
	}
	first := refused("/a")
	if first == "" {
		t.Fatal("the first refusal carries no event ID")
	}
	if second := refused("/b"); second != first {
		t.Fatalf("a repeated refusal names event %q, want the recorded %q", second, first)
	}
	clock.advance(eventRepeatWindow)
	third := refused("/c")
	if third == "" || third == first {
		t.Fatalf("the refusal after the window names event %q, want one of its own", third)
	}
	if err := events.Stop(); err != nil {
		t.Fatal(err)
	}
	recorded := shipped()
	if len(recorded) != 2 || recorded[0].EventID != first || recorded[1].EventID != third || recorded[1].Detail["repeats"] != float64(1) {
		t.Fatalf("recorded events = %+v, want the first and third refusals, the third with repeats 1", recorded)
	}
}
