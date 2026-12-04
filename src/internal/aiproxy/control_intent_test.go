package aiproxy

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/remoteapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// The bodyless route that stops the proxy answers only a call the CLI marks,
// never a client that followed an upstream's redirect. Stopping is the
// proxy's own business: the Console is asked nothing.
func TestStopRouteNeedsTheControlIntentHeaderAndAsksTheConsoleNothing(t *testing.T) {
	var consoleCalls atomic.Int32
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consoleCalls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	// An upstream that sends every POST on to the stop route.
	redirecting := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := http.Header{"Location": {phaseproxy.ControlURL + "/v1/stop"}}
		return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: header, Body: http.NoBody, Request: req}, nil
	})
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}, transport: redirecting}
	server := httptest.NewServer(proxy)
	defer server.Close()
	proxyURL := "http://phase:runtime-capability@" + strings.TrimPrefix(server.URL, "http://")

	request := httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/stop", nil)
	setProxyCapability(request, "runtime-capability")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "control_intent_required") {
		t.Fatalf("stop without the header: %d %s", recorder.Code, recorder.Body.String())
	}

	parsed, _ := url.Parse(proxyURL)
	following := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(parsed)}}
	response, err := following.Post("http://api.example.test/v1/items", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden || state.availability() != nil {
		t.Fatalf("a redirected POST stopped the proxy: status %d, availability %v", response.StatusCode, state.availability())
	}

	// A body is refused, with or without the mark.
	withBody := httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/stop", strings.NewReader("{}"))
	setProxyCapability(withBody, "runtime-capability")
	withBody.Header.Set(phaseproxy.ControlIntentHeader, "1")
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, withBody)
	if recorder.Code != http.StatusBadRequest || state.availability() != nil {
		t.Fatalf("stop with a body: %d %s", recorder.Code, recorder.Body.String())
	}

	control, err := phaseproxy.ControlClient(proxyURL, time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	stop, _ := http.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/stop", nil)
	stop.Header.Set(phaseproxy.ControlIntentHeader, "1")
	response, err = control.Do(stop)
	if err != nil {
		t.Fatal(err)
	}
	var stopped remoteapi.StopResponse
	if err := json.NewDecoder(response.Body).Decode(&stopped); err != nil || response.StatusCode != http.StatusOK ||
		stopped.SchemaVersion != agentapi.SchemaVersion || !stopped.Stopping {
		t.Fatalf("a marked stop: status %d, answer %+v, %v", response.StatusCode, stopped, err)
	}
	response.Body.Close()
	select {
	case fatal := <-state.fatal:
		if !errors.Is(fatal, errStoppedByControl) {
			t.Fatalf("the proxy stopped with %v", fatal)
		}
	case <-time.After(time.Second):
		t.Fatal("a marked stop did not stop the proxy")
	}
	if state.availability() == nil {
		t.Fatal("a stopped proxy still serves")
	}
	if consoleCalls.Load() != 0 {
		t.Fatalf("stopping the proxy asked the Console %d times", consoleCalls.Load())
	}
}
