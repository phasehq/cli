package aiproxy

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
)

// oddlyShapedRequests are requests whose method, authority or path the Console
// would refuse in an event, or that hold a credential-shaped value. extra is
// put in each as a header line.
func oddlyShapedRequests(extra string) []string {
	return []string{
		"GET http://api.example.test/AKIA0123456789ABCDEF HTTP/1.1\r\nHost: api.example.test\r\n" + extra + "\r\n",
		"GET! http://api.example.test/ HTTP/1.1\r\nHost: api.example.test\r\n" + extra + "\r\n",
		"GET / HTTP/1.1\r\nHost: " + strings.Repeat("h", 513) + "\r\n" + extra + "\r\n",
		"GET http://api.example.test/ HTTP/1.0\r\n" + extra + "\r\n",
		strings.Repeat("M", 33) + " http://api.example.test/ HTTP/1.1\r\nHost: api.example.test\r\n" + extra + "\r\n",
	}
}

// sendRaw writes one request to the proxy as written and returns the status
// line of the answer.
func sendRaw(t *testing.T, address, raw string) string {
	t.Helper()
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := connection.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	status, err := bufio.NewReader(connection).ReadString('\n')
	if err != nil {
		t.Fatalf("request %q: %v", raw, err)
	}
	return status
}

// Anyone who can reach the listener can send a request without the proxy's
// password, and a program started before the proxy was replaced sends its old
// one with every call. Each is answered 407 and leaves no event: nothing is
// kept on disk for it and nothing is sent to the Console, however the request
// was shaped.
func TestRequestsWithoutTheProxyPasswordAreRefusedAndLeaveNoEvent(t *testing.T) {
	client, shipped := eventConsole(t)
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client, "spool-capability"), "spool-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	spoolDirectory := t.TempDir()
	events, err := newEventBuffer(state, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Stop()
	proxy := httptest.NewServer(&httpProxy{state: state, events: events, lockdown: true})
	defer proxy.Close()

	stale := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("phase:the-password-of-an-earlier-proxy")) + "\r\n"
	for _, extra := range []string{"", stale} {
		for _, raw := range oddlyShapedRequests(extra) {
			if status := sendRaw(t, proxy.Listener.Addr().String(), raw); !strings.Contains(status, "407") {
				t.Fatalf("request %q: status %q", raw, status)
			}
		}
	}
	// The answer says what it always said.
	request := httptest.NewRequest(http.MethodGet, "http://api.example.test/", nil)
	response := httptest.NewRecorder()
	(&httpProxy{state: state, events: events}).ServeHTTP(response, request)
	if response.Code != http.StatusProxyAuthRequired || response.Header().Get("X-Phase-Error-Code") != "invalid_runtime_capability" ||
		response.Header().Get("Proxy-Authenticate") != `Basic realm="Phase Agent session"` || response.Header().Get(eventIDHeader) != "" ||
		!strings.Contains(response.Body.String(), `"code":"invalid_runtime_capability"`) ||
		!strings.Contains(response.Body.String(), `"message":"A valid Phase AI runtime capability is required."`) {
		t.Fatalf("refusal: status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}

	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 0 {
		t.Fatalf("refusals for a missing password spooled %d events, want none", len(files))
	}
	if err := events.Stop(); err != nil {
		t.Fatal(err)
	}
	if recorded := shipped(); len(recorded) != 0 {
		t.Fatalf("refusals for a missing password were recorded: %+v", recorded)
	}
	select {
	case fatal := <-state.fatal:
		t.Fatalf("requests without the password stopped the proxy: %v", fatal)
	default:
	}
}

// A refusal the proxy does record is durable, so its request-derived fields
// must pass Console's validation however the client shaped them; otherwise
// the refused batch would block every later one until the spool filled and
// the proxy stopped.
func TestOddlyShapedRefusedRequestsProduceDenialsConsoleAccepts(t *testing.T) {
	const runtimeCapability = "spool-runtime-capability"
	identifier := regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)
	control := regexp.MustCompile(`[\x00-\x1f\x7f]`)
	var rejected atomic.Int32
	var mu sync.Mutex
	accepted := map[string]agentapi.Event{}
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A lockdown refusal also reads the preset list in the background.
		if !strings.HasSuffix(r.URL.Path, "/events/") {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var batch agentapi.EventBatchRequest
		_ = json.Unmarshal(body, &batch)
		for _, event := range batch.Events {
			// Console's rules for the request-derived fields.
			if event.Method == "" || len(event.Method) > 32 || !identifier.MatchString(event.Method) ||
				event.Host == "" || len(event.Host) > 512 || control.MatchString(event.Host) ||
				len(event.Path) > 4096 || strings.Contains(event.Path, "AKIA") {
				rejected.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"code":"invalid_agent_event_batch","message":"invalid","retryable":false,"details":{}}}`))
				return
			}
		}
		mu.Lock()
		for _, event := range batch.Events {
			accepted[event.EventID] = event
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
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client, "spool-capability"), runtimeCapability)
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	events, err := newEventBuffer(state, time.Hour, t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Stop()
	// No Connection covers a host, and lockdown refuses what none covers.
	proxy := httptest.NewServer(&httpProxy{state: state, events: events, lockdown: true})
	defer proxy.Close()

	password := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("phase:"+runtimeCapability)) + "\r\n"
	for _, raw := range oddlyShapedRequests(password) {
		if status := sendRaw(t, proxy.Listener.Addr().String(), raw); !strings.Contains(status, "403") && !strings.Contains(status, "400") {
			t.Fatalf("request %q: status %q", raw, status)
		}
	}
	if err := events.Stop(); err != nil {
		t.Fatal(err)
	}
	if rejected.Load() != 0 {
		t.Fatalf("Console rejected %d batches", rejected.Load())
	}
	// Three kinds of refusal among the five: a readable method on the host, a
	// method that cannot be recorded on it, and an authority that cannot be.
	// The other two are of a kind already recorded.
	mu.Lock()
	defer mu.Unlock()
	kinds := map[string]bool{}
	for _, event := range accepted {
		kinds[event.Method+" "+event.Host] = true
		if event.Outcome != "denied" || event.ProxyDecision != "block" {
			t.Fatalf("refusal event = %+v", event)
		}
	}
	if len(accepted) != 3 || !kinds["GET api.example.test"] || !kinds["UNKNOWN api.example.test"] || !kinds["GET redacted.invalid"] {
		t.Fatalf("Console accepted %+v, want one denial of each of three kinds", accepted)
	}
	select {
	case fatal := <-state.fatal:
		t.Fatalf("refused requests stopped the proxy: %v", fatal)
	default:
	}
}
