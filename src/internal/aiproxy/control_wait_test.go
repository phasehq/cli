package aiproxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// waitTestProxy is a proxy whose Console answers a poll of request-1 with
// what status holds, and counts the polls.
func waitTestProxy(t *testing.T, status *atomic.Value, polls *atomic.Int32) (*httpProxy, func(target string) (int, string)) {
	t.Helper()
	const backendCredential = "backend-window-capability"
	var approvalURL string
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || !strings.HasSuffix(req.URL.Path, "/requests/request-1/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		polls.Add(1)
		answer := map[string]any{
			"id": "request-1", "status": status.Load(), "kind": "setup", "credentialProvider": "github",
			"credentialName": "GitHub production", "serviceType": "github", "approvalUrl": approvalURL,
			// Not the Console's to say: the proxy drops it.
			"waitEnded": true,
		}
		if status.Load() == "denied" {
			answer["resolutionNote"] = "not this week"
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(console.Close)
	approvalURL = console.URL + "/phase/agents/requests?request=request-1&action=setup"
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, controlAccessSessionPayload(backendCredential, 1), "runtime-window-capability")
	t.Cleanup(state.destroy)
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}
	ask := func(target string) (int, string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+target, nil)
		setProxyCapability(request, "runtime-window-capability")
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		return recorder.Code, recorder.Body.String()
	}
	return proxy, ask
}

func shortWaits(t *testing.T, interval, window time.Duration) {
	t.Helper()
	previousInterval, previousWindow := controlPollInterval, controlWaitWindow
	controlPollInterval, controlWaitWindow = interval, window
	t.Cleanup(func() { controlPollInterval, controlWaitWindow = previousInterval, previousWindow })
}

// A request is waited on for one window in all, at the poll pace, and then no
// more: a call that asks to wait again is answered at once and says the wait
// has ended, and an Agent that asks in a loop reaches the Console no more
// often than a wait would. Before, every call waited as long as it asked,
// three seconds apart, for as long as the Agent kept calling: about 9,600
// asks for a request left pending overnight.
func TestARequestIsWaitedOnForOneWindowAndThenOnlyWhenAsked(t *testing.T) {
	shortWaits(t, 100*time.Millisecond, 450*time.Millisecond)
	var status atomic.Value
	status.Store("pending")
	var polls atomic.Int32
	_, ask := waitTestProxy(t, &status, &polls)

	// The first call asks for far longer than the window and gets the window.
	started := time.Now()
	code, body := ask("/v1/requests/request-1?wait=300")
	elapsed := time.Since(started)
	if code != http.StatusOK || !strings.Contains(body, `"status":"pending"`) || !strings.Contains(body, `"waitEnded":true`) ||
		!strings.Contains(body, `"pollUrl":"http://phase.invalid/v1/requests/request-1"`) || !strings.Contains(body, `"approvalUrl":"`) {
		t.Fatalf("the first wait: %d %s", code, body)
	}
	if elapsed < 400*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("the first wait took %v, not about the window", elapsed)
	}
	// One ask at once, then one each interval: five, give or take one.
	if got := polls.Load(); got < 4 || got > 6 {
		t.Fatalf("the Console was asked %d times in one window of 450ms at 100ms", got)
	}

	// Asking to wait again is answered at once, however often.
	afterWindow := polls.Load()
	started = time.Now()
	for i := 0; i < 20; i++ {
		code, body = ask("/v1/requests/request-1?wait=300")
		if code != http.StatusOK || !strings.Contains(body, `"status":"pending"`) || !strings.Contains(body, `"waitEnded":true`) || !strings.Contains(body, `"approvalUrl":"`) {
			t.Fatalf("a call after the window: %d %s", code, body)
		}
	}
	if elapsed := time.Since(started); elapsed > 300*time.Millisecond {
		t.Fatalf("twenty calls after the window took %v: they waited", elapsed)
	}
	// Twenty calls in well under three intervals: at most a few reached the Console.
	if got := polls.Load() - afterWindow; got > 3 {
		t.Fatalf("twenty calls in a loop asked the Console %d times", got)
	}

	// The human answers. The next check, a poll interval later, says so, and
	// the request is forgotten: nothing of the wait is on record for it.
	status.Store("denied")
	time.Sleep(120 * time.Millisecond)
	code, body = ask("/v1/requests/request-1")
	if code != http.StatusOK || !strings.Contains(body, `"status":"denied"`) || !strings.Contains(body, "not this week") ||
		strings.Contains(body, "waitEnded") || strings.Contains(body, "pollUrl") {
		t.Fatalf("after the answer: %d %s", code, body)
	}
}

// A call that does not wait asks the Console once, and what the Console sent
// as waitEnded is never passed on: only the proxy says the wait has ended.
func TestACallThatDoesNotWaitAsksOnceAndNeverSaysTheWaitEnded(t *testing.T) {
	shortWaits(t, 50*time.Millisecond, time.Minute)
	var status atomic.Value
	status.Store("pending")
	var polls atomic.Int32
	_, ask := waitTestProxy(t, &status, &polls)
	code, body := ask("/v1/requests/request-1")
	if code != http.StatusOK || !strings.Contains(body, `"status":"pending"`) || strings.Contains(body, "waitEnded") || polls.Load() != 1 {
		t.Fatalf("%d polls: %d %s", polls.Load(), code, body)
	}
	// Again within the interval: from what the Console just said.
	if _, body = ask("/v1/requests/request-1"); polls.Load() != 1 || !strings.Contains(body, `"status":"pending"`) {
		t.Fatalf("%d polls for two calls a moment apart: %s", polls.Load(), body)
	}
	// And after it, the Console is asked.
	time.Sleep(60 * time.Millisecond)
	if _, _ = ask("/v1/requests/request-1"); polls.Load() != 2 {
		t.Fatalf("%d polls after the interval", polls.Load())
	}
}

// The window is one request's, shared by every call that waits on it: two
// calls at once do not each get the whole of it, and time a call did not wait
// out is given back.
func TestTheWaitWindowIsSharedAndUnusedTimeGivenBack(t *testing.T) {
	shortWaits(t, time.Second, time.Minute)
	var waits requestWaits
	now := time.Now()
	if got := waits.grant("a", 300*time.Second, now); got != time.Minute {
		t.Fatalf("the first call was granted %v", got)
	}
	if got := waits.grant("a", 10*time.Second, now); got != 0 || !waits.ended("a") {
		t.Fatalf("a second call at the same time was granted %v", got)
	}
	// The first returned after 20 seconds: 40 are left.
	waits.giveBack("a", 40*time.Second)
	if waits.ended("a") {
		t.Fatal("the window is used up after time was given back")
	}
	if got := waits.grant("a", 25*time.Second, now); got != 25*time.Second {
		t.Fatalf("granted %v of the 40 seconds left", got)
	}
	if got := waits.grant("a", 25*time.Second, now); got != 15*time.Second {
		t.Fatalf("granted %v of the 15 seconds left", got)
	}
	// Another request has its own.
	if got := waits.grant("b", 5*time.Second, now); got != 5*time.Second || waits.ended("b") {
		t.Fatalf("another request was granted %v", got)
	}
	// A call that does not wait takes nothing.
	if got := waits.grant("c", 0, now); got != 0 || waits.ended("c") {
		t.Fatalf("a call that does not wait: %v", got)
	}
	// What is on record stays bounded.
	for i := 0; i < 2*maxRequestWaits; i++ {
		waits.note(&agentapi.RequestResponse{ID: "r" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + time.Duration(i).String(), Status: "pending"}, now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(waits.entries) > maxRequestWaits {
		t.Fatalf("%d requests on record", len(waits.entries))
	}
}
