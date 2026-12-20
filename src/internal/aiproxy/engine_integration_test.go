package aiproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// testRun is the run label of every proxy the tests start. Their fake
// Consoles answer a config call with it, as the Console echoes the label of
// the call it answers.
const testRun = "run-test-0123456789abcdef"

// testEnvelope is what a test proxy's Console calls carry. durableTestToken is
// a person's, so it names a Workflow.
func testEnvelope() agentapi.RuntimeEnvelope {
	return agentapi.RuntimeEnvelope{SchemaVersion: agentapi.SchemaVersion, WorkflowID: "workflow-test", Run: testRun}
}

func durableTestToken() string {
	return "pss_user:v1:" + strings.Repeat("a", 64) + ":" + strings.Repeat("b", 64) + ":" + strings.Repeat("c", 64) + ":" + strings.Repeat("d", 64)
}

func TestExecutableProxyCONNECTInjectionPolicyControlAndEventRedaction(t *testing.T) {
	const (
		decoyToken = "ghp_phx_decoy_01234567890123456789012345678901"
		liveToken  = "ghp_live_proxy_only_012345678901234567890123"
	)
	var upstreamAuthorization, upstreamExpect, upstreamBody atomic.Value
	var upstreamHits atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		upstreamAuthorization.Store(r.Header.Get("Authorization"))
		upstreamExpect.Store(r.Header.Get("Expect"))
		body, _ := io.ReadAll(r.Body)
		upstreamBody.Store(string(body))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	upstreamHost, upstreamPort, _ := net.SplitHostPort(upstreamURL.Host)
	var explicitAuthorization atomic.Value
	explicitUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		explicitAuthorization.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer explicitUpstream.Close()
	explicitURL, _ := url.Parse(explicitUpstream.URL)
	_, explicitPort, _ := net.SplitHostPort(explicitURL.Host)

	var mu sync.Mutex
	var eventBodies [][]byte
	var relayedRequests int
	var approvalOrigin string
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/runtime/events/"):
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			eventBodies = append(eventBodies, body)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
		case strings.HasSuffix(r.URL.Path, "/runtime/context/"):
			var envelope agentapi.RuntimeEnvelope
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&envelope) != nil || envelope.Run != testRun || envelope.WorkflowID != "workflow-test" {
				t.Errorf("context call = %s with envelope %+v", r.Method, envelope)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 1, "markdown": "safe context"})
		case strings.HasSuffix(r.URL.Path, "/requests/"):
			mu.Lock()
			relayedRequests++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "request-1", "status": "pending",
				"approvalUrl": approvalOrigin + "/phase/requests?request=request-1",
			})
		default:
			t.Errorf("unexpected console route: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer console.Close()
	approvalOrigin = console.URL
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}

	session := decodeTestSession(t, map[string]any{
		"schemaVersion": 1, "run": testRun,
		"configGeneration": 1, "configEnv": map[string]string{},
		"connections": []any{map[string]any{
			"grantId": "grant-github", "connectionId": "connection-github", "credentialId": "credential-github",
			"serviceType": "github", "protocol": "http",
			"hosts":       []any{map[string]any{"match": "exact", "value": upstreamHost, "port": mustPort(t, upstreamPort)}},
			"injection":   map[string]any{"action": "set_header", "name": "Authorization", "valueFormat": "Bearer {value}", "valueFrom": map[string]any{"source": "credential", "field": "access_token"}},
			"identifiers": map[string]string{}, "decoyMaterial": map[string]string{"access_token": decoyToken},
			"configEnv": map[string]string{}, "agentEnv": map[string]string{"GITHUB_TOKEN": decoyToken},
			"environmentBindings": []any{map[string]any{"name": "GITHUB_TOKEN", "action": "set", "source": "decoy", "sourceField": "access_token", "sensitive": true, "systemManaged": true}},
			"secretMaterial":      map[string]string{"access_token": liveToken},
		}, map[string]any{
			"grantId": "grant-explicit", "connectionId": "connection-explicit", "credentialId": "credential-explicit",
			"serviceType": "github", "protocol": "http",
			"hosts":       []any{map[string]any{"match": "exact", "value": upstreamHost, "port": mustPort(t, explicitPort)}},
			"injection":   map[string]any{"action": "set_header", "name": "Authorization", "valueFormat": "Bearer {value}", "valueFrom": map[string]any{"source": "credential", "field": "access_token"}},
			"identifiers": map[string]string{}, "decoyMaterial": map[string]string{"access_token": decoyToken},
			"configEnv": map[string]string{}, "agentEnv": map[string]string{}, "environmentBindings": []any{},
			"secretMaterial": map[string]string{"access_token": liveToken},
			// This upstream is a plain-HTTP test server.
			"allowPlainHttp": true,
		}},
	})
	ca, certPEM, _, err := phaseproxy.GenerateCA(24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caDirectory := t.TempDir()
	certificatePath := filepath.Join(caDirectory, "ca.pem")
	bundlePath := filepath.Join(caDirectory, "ca-bundle.pem")
	if err := os.WriteFile(certificatePath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	proxySession := &airuntime.ProxySession{Envelope: testEnvelope(), Identity: leakTestIdentity, Config: session, Client: client, CA: ca, CAPaths: phaseproxy.CAPaths{Certificate: certificatePath, Bundle: bundlePath}}

	engine := New()
	engine.ListenAddress = unusedTestListenAddresses(t, "127.0.0.1")[0]
	engine.RefreshInterval = time.Hour
	engine.EventFlushInterval = 20 * time.Millisecond
	engine.EventSpoolDirectory = t.TempDir()
	engine.Transport = upstream.Client().Transport
	started := make(chan Endpoints, 1)
	engine.OnStarted = func(endpoints Endpoints) { started <- endpoints }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Serve(ctx, proxySession) }()
	var endpoints Endpoints
	select {
	case endpoints = <-started:
	case err := <-done:
		t.Fatalf("proxy engine stopped before start: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("proxy engine did not start")
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("append proxy CA")
	}
	proxyURL, _ := url.Parse(endpoints.ProxyURL.Reveal())
	runtimeCapability, _ := proxyURL.User.Password()
	if !strings.HasPrefix(runtimeCapability, "phase_runtime_") {
		t.Fatal("proxy did not use a process-local runtime capability")
	}
	httpClient := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}

	request, _ := http.NewRequest(http.MethodGet, upstream.URL+"/allowed", nil)
	request.Header.Set("Authorization", "Bearer "+decoyToken)
	response, err := httpClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("allowed status = %d", response.StatusCode)
	}
	if got, _ := upstreamAuthorization.Load().(string); got != "Bearer "+liveToken {
		t.Fatalf("upstream authorization was not injected: %q", got)
	}
	explicitRequest, _ := http.NewRequest(http.MethodGet, explicitUpstream.URL+"/explicit", nil)
	explicitRequest.Header.Set("Authorization", "Bearer "+decoyToken)
	explicitResponse, err := httpClient.Do(explicitRequest)
	if err != nil {
		t.Fatal(err)
	}
	explicitResponse.Body.Close()
	if explicitResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("explicit proxy status = %d", explicitResponse.StatusCode)
	}
	if got, _ := explicitAuthorization.Load().(string); got != "Bearer "+liveToken {
		t.Fatalf("explicit proxy did not inject credential: %q", got)
	}

	denied, _ := http.NewRequest(http.MethodGet, upstream.URL+"/blocked", nil)
	denied.Header.Set("Authorization", "Bearer "+decoyToken)
	response, err = httpClient.Do(denied)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("connection-authorized status = %d, want 200", response.StatusCode)
	}
	// Every managed request hands its Console event ID back to the client so
	// a CLI invocation can be correlated with the proxy's record of it.
	successEventID := response.Header.Get("X-Phase-Event-Id")
	if !strings.HasPrefix(successEventID, "event-") {
		t.Fatalf("proxied response event ID = %q", successEventID)
	}

	const withheldBody = "body held back until the tunnel answers 100 Continue"
	assertTunnelAnswersExpectContinue(t, endpoints.ProxyAddress, proxyURL, roots, upstreamHost, upstreamPort, decoyToken, withheldBody)
	if got, _ := upstreamBody.Load().(string); got != withheldBody {
		t.Fatalf("upstream body after 100-continue = %q", got)
	}
	if got, _ := upstreamExpect.Load().(string); got != "" {
		t.Fatalf("Expect header was forwarded upstream: %q", got)
	}
	if got, _ := upstreamAuthorization.Load().(string); got != "Bearer "+liveToken {
		t.Fatalf("100-continue upload was not re-credentialed: %q", got)
	}

	hitsBeforeMinting := upstreamHits.Load()
	minting, _ := http.NewRequest(http.MethodPost, upstream.URL+"/app/installations/42/access_tokens", strings.NewReader("{}"))
	minting.Header.Set("Authorization", "Bearer "+decoyToken)
	response, err = httpClient.Do(minting)
	if err != nil {
		t.Fatal(err)
	}
	mintingBody, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden || response.Header.Get("X-Phase-Error-Code") != "agent_access_policy_blocked" ||
		!strings.Contains(string(mintingBody), `"rule":"secret_guard"`) || !strings.Contains(string(mintingBody), `"class":"credential_minting"`) ||
		!strings.Contains(string(mintingBody), "mint a new credential") {
		t.Fatalf("credential minting status = %d body=%s", response.StatusCode, mintingBody)
	}
	if upstreamHits.Load() != hitsBeforeMinting {
		t.Fatal("credential-minting request reached the upstream")
	}
	if blockedEventID := response.Header.Get("X-Phase-Event-Id"); !strings.HasPrefix(blockedEventID, "event-") || blockedEventID == successEventID {
		t.Fatalf("refused request event ID = %q (success was %q)", blockedEventID, successEventID)
	}

	assertInvalidCONNECTCapability(t, endpoints.ProxyAddress, upstreamURL.Host)
	assertControlContextAndIDOR(t, endpoints.ProxyURL.Reveal(), &relayedRequests, &mu)

	time.Sleep(60 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("engine shutdown: %v", err)
	}
	mu.Lock()
	joinedEvents := bytes.Join(eventBodies, nil)
	mu.Unlock()
	if len(joinedEvents) == 0 {
		t.Fatal("expected proxy audit events")
	}
	for _, forbidden := range []string{runtimeCapability, liveToken} {
		if bytes.Contains(joinedEvents, []byte(forbidden)) {
			t.Fatalf("event batch leaked secret %q: %s", forbidden, joinedEvents)
		}
	}
}

// decodeTestSession decodes a config payload as the Console would send it for
// a test proxy's run.
func decodeTestSession(t *testing.T, value map[string]any) *agentapi.RuntimeConfig {
	t.Helper()
	if connections, ok := value["connections"].([]any); ok {
		for _, raw := range connections {
			if connection, ok := raw.(map[string]any); ok {
				withProviderRules(connection)
				service, _ := connection["serviceType"].(string)
				if _, present := connection["credentialProvider"]; !present {
					connection["credentialProvider"] = service
				}
				if _, present := connection["credentialName"]; !present {
					connection["credentialName"] = "Test " + service + " credential"
				}
				if _, present := connection["credentialRevision"]; !present {
					connection["credentialRevision"] = "credential-v1"
				}
				if _, present := connection["authorization"]; !present {
					connection["authorization"] = map[string]any{
						"version": 1, "mode": "connection", "accessMode": "allow", "state": "allowed",
					}
				}
			}
		}
	}
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var session agentapi.RuntimeConfig
	if err := json.Unmarshal(payload, &session); err != nil {
		t.Fatal(err)
	}
	if session.Run == "" {
		session.Run = testRun
	}
	return &session
}

func mustPort(t *testing.T, value string) int {
	t.Helper()
	var port int
	if _, err := fmt.Sscanf(value, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return port
}

func assertInvalidCONNECTCapability(t *testing.T, proxyAddress, target string) {
	t.Helper()
	connection, err := net.Dial("tcp", proxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	wrong := base64.StdEncoding.EncodeToString([]byte("phase:wrong-session"))
	_, _ = fmt.Fprintf(connection, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, wrong)
	response, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("invalid #1 CONNECT status = %d", response.StatusCode)
	}
}

func assertControlContextAndIDOR(t *testing.T, rawProxyURL string, relayedRequests *int, mu *sync.Mutex) {
	t.Helper()
	proxyURL, err := url.Parse(rawProxyURL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	request, _ := http.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/context", nil)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("safe context")) {
		t.Fatalf("control context status=%d body=%s", response.StatusCode, body)
	}

	// An Agent cannot point a request at another Workflow: the proxy alone
	// names the Workflow, and a body that tries to is refused.
	idorBody := strings.NewReader(`{"workflowId":"another-workflow","connectionId":"connection-github","markdown":"scope"}`)
	request, _ = http.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests", idorBody)
	request.Header.Set("Content-Type", "application/json")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("control IDOR status = %d", response.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if *relayedRequests != 0 {
		t.Fatal("cross-Workflow control request reached Console")
	}
}

// The proxy runs until the Console says its access is revoked: HTTP 401, or
// the code agent_access_revoked. That refresh is the proxy's last, and what
// it stops with is the plain message a person reads.
func TestRefreshEndsTheProxyWhenTheConsoleSaysAccessIsRevoked(t *testing.T) {
	for name, answer := range map[string]struct {
		status int
		body   string
	}{
		"401 with the code":  {http.StatusUnauthorized, `{"error":{"code":"agent_access_revoked","message":"The Agent is disabled.","retryable":false,"details":{}}}`},
		"401 alone":          {http.StatusUnauthorized, `{"error":"Token expired or deleted"}`},
		"the code under 403": {http.StatusForbidden, `{"error":{"code":"agent_access_revoked","message":"The Workflow was deleted.","retryable":false,"details":{}}}`},
	} {
		t.Run(name, func(t *testing.T) {
			var fetches atomic.Int32
			console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/runtime/config/") {
					t.Errorf("the monitor called %s %s", r.Method, r.URL.Path)
				}
				fetches.Add(1)
				w.WriteHeader(answer.status)
				_, _ = w.Write([]byte(answer.body))
			}))
			defer console.Close()
			client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
			if err != nil {
				t.Fatal(err)
			}
			state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "monitor-runtime-capability")
			if err != nil {
				t.Fatal(err)
			}
			defer state.destroy()
			engine := New()
			engine.RefreshInterval = 10 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stopped := make(chan struct{})
			go func() {
				defer close(stopped)
				engine.monitor(ctx, state)
			}()
			select {
			case err := <-state.fatal:
				if err != airuntime.ErrAccessRevoked {
					t.Fatalf("fatal = %v, want the revoked access message alone", err)
				}
			case <-time.After(time.Second):
				t.Fatal("revoked access did not stop the proxy")
			}
			if err := state.availability(); err == nil {
				t.Fatal("revoked access left the proxy serving")
			}
			// It is final: the monitor has stopped and asks nothing more.
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Fatal("the monitor kept running after access was revoked")
			}
			asked := fetches.Load()
			time.Sleep(50 * time.Millisecond)
			if fetches.Load() != asked || asked != 1 {
				t.Fatalf("the Console was asked %d times, then %d", asked, fetches.Load())
			}
		})
	}
}

// Any other failed refresh is transient. The proxy stops serving while the
// Console cannot confirm its config, unless the Console only rate-limited the
// refresh of a recent config; it keeps running, and serves again with the
// first refresh that succeeds.
func TestTransientRefreshFailureDoesNotEndTheProxy(t *testing.T) {
	for name, answer := range map[string]struct {
		status int
		body   string
		serves bool
	}{
		"the config changed while it was built": {http.StatusConflict, `{"error":{"code":"agent_config_changed","message":"Fetch the config again.","retryable":true,"details":{}}}`, false},
		"the Console is unavailable":            {http.StatusServiceUnavailable, `{"error":{"code":"unavailable","message":"unavailable","retryable":true,"details":{}}}`, false},
		"rate limited":                          {http.StatusTooManyRequests, `{"error":{"code":"throttled","message":"slow down","retryable":true,"details":{}}}`, true},
		"the Workflow is not this caller's":     {http.StatusForbidden, `{"error":{"code":"agent_workflow_forbidden","message":"forbidden","retryable":false,"details":{}}}`, false},
		"an answer that is not JSON":            {http.StatusBadGateway, `<html>bad gateway</html>`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var failing atomic.Bool
			var fetches atomic.Int32
			failing.Store(true)
			console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetches.Add(1)
				if failing.Load() {
					w.WriteHeader(answer.status)
					_, _ = w.Write([]byte(answer.body))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 1, "run": testRun, "configGeneration": 1, "configEnv": map[string]string{}, "connections": []any{}})
			}))
			defer console.Close()
			client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
			if err != nil {
				t.Fatal(err)
			}
			state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "monitor-runtime-capability")
			if err != nil {
				t.Fatal(err)
			}
			defer state.destroy()
			engine := New()
			engine.RefreshInterval = 5 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go engine.monitor(ctx, state)

			deadline := time.Now().Add(2 * time.Second)
			for fetches.Load() < 5 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			select {
			case err := <-state.fatal:
				t.Fatalf("a transient failure ended the proxy: %v", err)
			default:
			}
			if fetches.Load() < 5 {
				t.Fatalf("the monitor stopped refreshing after %d failures", fetches.Load())
			}
			if served := state.availability() == nil; served != answer.serves {
				t.Fatalf("served on a config the Console did not confirm: %t, want %t", served, answer.serves)
			}
			failing.Store(false)
			for state.availability() != nil && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if err := state.availability(); err != nil {
				t.Fatalf("the proxy did not serve again once the Console answered: %v", err)
			}
			select {
			case err := <-state.fatal:
				t.Fatalf("the proxy ended after recovering: %v", err)
			default:
			}
		})
	}
}

// Nothing about a proxy ends by the clock. On a clock that is moved a day and
// an hour on, the proxy still serves, still accepts its tools and has gone on
// refreshing every fifteen seconds: it runs until its command ends or the
// Console says its access is revoked.
func TestProxyKeepsRunningPastADay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The Console answers from memory: nothing here waits on a real clock.
		var fetches atomic.Int32
		console := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/runtime/config/") {
				t.Errorf("the monitor called %s %s", request.Method, request.URL.Path)
			}
			fetches.Add(1)
			body := `{"schemaVersion":1,"run":"` + testRun + `","configGeneration":1,"configEnv":{},"connections":[]}`
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
		})}
		client, err := agentapi.NewClient("https://console.example.test", durableTestToken(), console)
		if err != nil {
			t.Fatal(err)
		}
		state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "long-running-capability")
		if err != nil {
			t.Fatal(err)
		}
		defer state.destroy()

		started := time.Now()
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			New().monitor(ctx, state)
		}()
		time.Sleep(25 * time.Hour)
		synctest.Wait()

		if ran := time.Since(started); ran < 25*time.Hour {
			t.Fatalf("the clock moved %s", ran)
		}
		select {
		case err := <-state.fatal:
			t.Fatalf("the proxy ended on its own: %v", err)
		case <-stopped:
			t.Fatal("the monitor stopped on its own")
		default:
		}
		if err := state.availability(); err != nil {
			t.Fatalf("the proxy stopped serving: %v", err)
		}
		if !state.authenticateRuntimeCapability("long-running-capability") {
			t.Fatal("the proxy stopped accepting its tools")
		}
		// One refresh every fifteen seconds, for the whole of it.
		if want := int32(25 * time.Hour / (15 * time.Second)); fetches.Load() < want-1 || fetches.Load() > want+1 {
			t.Fatalf("the monitor made %d refreshes in 25 hours, want %d", fetches.Load(), want)
		}
		cancel()
		<-stopped
	})
}

func TestControlRequestAPIRejectsBrowserWorkflowScopeAndUnsafeContext(t *testing.T) {
	var requestCalls atomic.Int32
	var relayed map[string]any
	var approvalOrigin string
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/requests/"):
			requestCalls.Add(1)
			relayed = nil
			_ = json.NewDecoder(r.Body).Decode(&relayed)
			if relayed["kind"] == "setup" {
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "request-credential", "status": "pending", "kind": "setup",
					"credentialProvider": "github", "credentialName": "GitHub production", "serviceType": "github",
					"approvalUrl": approvalOrigin + "/phase/requests?request=request-credential&action=setup",
				})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "request-1", "status": "pending", "kind": "credential_update",
				"connectionId": "connection-1", "credentialId": "credential-1", "credentialProvider": "aws", "credentialName": "AWS production", "grantId": "grant-1",
				"markdown":    "Update AWS deployment permissions",
				"approvalUrl": approvalOrigin + "/phase/requests?request=request-1&action=setup",
			})
		case strings.HasSuffix(r.URL.Path, "/runtime/context/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"schemaVersion": 1, "markdown": "unsafe runtime-control-only",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer console.Close()
	approvalOrigin = console.URL
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "runtime-control-only")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	proxyHandler := &httpProxy{state: state, control: &controlHandler{state: state}}

	request := httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests", strings.NewReader(`{"kind":"credential_update","connectionId":"connection-1","credentialId":"credential-1","credentialProvider":"aws","credentialName":"AWS production","markdown":"update deployment permissions"}`))
	setProxyCapability(request, "runtime-control-only")
	recorder := httptest.NewRecorder()
	proxyHandler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnsupportedMediaType || requestCalls.Load() != 0 {
		t.Fatalf("missing content type status=%d calls=%d", recorder.Code, requestCalls.Load())
	}

	request = httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests", strings.NewReader(`{"kind":"credential_update","connectionId":"connection-1","credentialId":"credential-1","credentialProvider":"aws","credentialName":"AWS production","markdown":"update deployment permissions"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://untrusted.example")
	setProxyCapability(request, "runtime-control-only")
	recorder = httptest.NewRecorder()
	proxyHandler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden || requestCalls.Load() != 0 {
		t.Fatalf("browser mutation status=%d calls=%d", recorder.Code, requestCalls.Load())
	}

	request = httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests", strings.NewReader(`{"workflowId":"workflow-other","kind":"credential_update","connectionId":"connection-1","credentialId":"credential-1","credentialProvider":"aws","credentialName":"AWS production","markdown":"update deployment permissions"}`))
	request.Header.Set("Content-Type", "application/json")
	setProxyCapability(request, "runtime-control-only")
	recorder = httptest.NewRecorder()
	proxyHandler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || requestCalls.Load() != 0 {
		t.Fatalf("client Workflow scope status=%d calls=%d", recorder.Code, requestCalls.Load())
	}

	request = httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests", strings.NewReader(`{"kind":"credential_update","connectionId":"connection-1","credentialId":"credential-1","credentialProvider":"aws","credentialName":"AWS production","markdown":"update deployment permissions","dedupKey":"deploy-1"}`))
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	setProxyCapability(request, "runtime-control-only")
	recorder = httptest.NewRecorder()
	proxyHandler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated || requestCalls.Load() != 1 || relayed["schemaVersion"] != float64(agentapi.SchemaVersion) || relayed["connectionId"] != "connection-1" {
		t.Fatalf("valid request status=%d calls=%d relayed=%v body=%s", recorder.Code, requestCalls.Load(), relayed, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"connectionId":"connection-1"`) ||
		!strings.Contains(recorder.Body.String(), `"grantId":"grant-1"`) ||
		!strings.Contains(recorder.Body.String(), `"markdown":"Update AWS deployment permissions"`) ||
		!strings.Contains(recorder.Body.String(), `"kind":"credential_update"`) ||
		!strings.Contains(recorder.Body.String(), `\u0026action=setup`) {
		t.Fatalf("request response contract was not relayed faithfully: %s", recorder.Body.String())
	}
	// The Workflow a request is for is the proxy's own, and nothing of the
	// proxy's run goes with a request.
	if relayed["workflowId"] != "workflow-test" || relayed["run"] != nil || relayed["client"] != nil {
		t.Fatalf("the relayed request names the wrong Workflow or carries the run: %v", relayed)
	}
	for _, removed := range []string{"requested", "applyOnApprove", "serviceType"} {
		if _, exists := relayed[removed]; exists {
			t.Fatalf("field %s was unexpectedly relayed for credential update: %v", removed, relayed)
		}
	}

	request = httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests", strings.NewReader(`{"kind":"setup","credentialProvider":"github","credentialName":"GitHub production","serviceType":"github","markdown":"Password access is required","dedupKey":"github-password"}`))
	request.Header.Set("Content-Type", "application/json")
	setProxyCapability(request, "runtime-control-only")
	recorder = httptest.NewRecorder()
	proxyHandler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated || requestCalls.Load() != 2 ||
		relayed["schemaVersion"] != float64(agentapi.SchemaVersion) ||
		relayed["kind"] != "setup" || relayed["credentialProvider"] != "github" || relayed["credentialName"] != "GitHub production" ||
		relayed["serviceType"] != "github" {
		t.Fatalf("credential request status=%d calls=%d relayed=%v body=%s", recorder.Code, requestCalls.Load(), relayed, recorder.Body.String())
	}
	if _, exists := relayed["connectionId"]; exists {
		t.Fatalf("setup request relayed a connectionId: %v", relayed)
	}
	if !strings.Contains(recorder.Body.String(), `"kind":"setup"`) ||
		!strings.Contains(recorder.Body.String(), `"id":"request-credential"`) ||
		!strings.Contains(recorder.Body.String(), `"credentialProvider":"github"`) ||
		!strings.Contains(recorder.Body.String(), `"credentialName":"GitHub production"`) ||
		!strings.Contains(recorder.Body.String(), `"serviceType":"github"`) ||
		!strings.Contains(recorder.Body.String(), `\u0026action=setup`) {
		t.Fatalf("credential response contract was not relayed faithfully: %s", recorder.Body.String())
	}

	for _, body := range []string{
		`{"kind":"setup","connectionId":"connection-1","credentialProvider":"github","credentialName":"GitHub","serviceType":"github","markdown":"need a key"}`,
		`{"kind":"setup","credentialProvider":"github/oauth","credentialName":"GitHub","serviceType":"github","markdown":"need a key"}`,
		`{"kind":"setup","credentialProvider":"github","credentialName":"GitHub","serviceType":"github","markdown":"need a key","workflowId":"workflow-other"}`,
		`{"kind":"setup","credentialProvider":"github","credentialName":"GitHub","serviceType":"github","markdown":"need a key","run":"run-of-another-start"}`,
		`{"kind":"setup","credentialProvider":"github","credentialName":"GitHub","serviceType":"github/enterprise","markdown":"need a key"}`,
		`{"kind":"setup ","credentialProvider":"github","credentialName":"GitHub","serviceType":"github","markdown":"need a key"}`,
		`{"kind":"setup","credentialProvider":" github","credentialName":"GitHub","serviceType":"github","markdown":"need a key"}`,
		`{"kind":"setup","credentialProvider":"github","credentialName":" GitHub","serviceType":"github","markdown":"need a key"}`,
		`{"kind":"setup","credentialProvider":"github","credentialName":"GitHub","serviceType":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","markdown":"need a key"}`,
		`{"kind":"unsupported","connectionId":"connection-1","credentialProvider":"aws","credentialName":"AWS","markdown":"need access"}`,
		`{"kind":"credential_update","connectionId":"connection/1","credentialId":"credential-1","credentialProvider":"aws","credentialName":"AWS","markdown":"need access"}`,
		`{"kind":"credential_update","connectionId":"connection-1","credentialId":"credential-1","credentialProvider":"aws","credentialName":"AWS","markdown":"need access","dedupKey":"invalid/key"}`,
		`{"kind":"credential_update","connectionId":"connection-1","credentialId":"credential-1","credentialProvider":"aws","credentialName":"AWS","markdown":"need access","unexpected":true}`,
	} {
		request = httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		setProxyCapability(request, "runtime-control-only")
		recorder = httptest.NewRecorder()
		proxyHandler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest || requestCalls.Load() != 2 {
			t.Fatalf("unsafe request body=%s status=%d calls=%d response=%s", body, recorder.Code, requestCalls.Load(), recorder.Body.String())
		}
	}

	request = httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/context", nil)
	setProxyCapability(request, "runtime-control-only")
	recorder = httptest.NewRecorder()
	proxyHandler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadGateway || strings.Contains(recorder.Body.String(), "runtime-control-only") {
		t.Fatalf("unsafe context status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func emptyProxySession(t *testing.T, client *agentapi.Client) *airuntime.ProxySession {
	t.Helper()
	session := decodeTestSession(t, map[string]any{
		"schemaVersion": 1, "run": testRun,
		"configGeneration": 1, "configEnv": map[string]string{}, "connections": []any{},
	})
	ca, _, _, err := phaseproxy.GenerateCA(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &airuntime.ProxySession{Envelope: testEnvelope(), Identity: leakTestIdentity, Config: session, Client: client, CA: ca}
}

// assertTunnelAnswersExpectContinue behaves like the AWS CLI: it sends the
// headers of an upload with Expect: 100-continue and does not send the body
// until the tunnel answers with 100 Continue.
func assertTunnelAnswersExpectContinue(t *testing.T, proxyAddress string, proxyURL *url.URL, roots *x509.CertPool, upstreamHost, upstreamPort, decoyToken, body string) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", proxyAddress, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	target := net.JoinHostPort(upstreamHost, upstreamPort)
	capability, _ := proxyURL.User.Password()
	basic := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + capability))
	if _, err := fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, basic); err != nil {
		t.Fatal(err)
	}
	connectResponse, err := http.ReadResponse(bufio.NewReader(raw), nil)
	if err != nil || connectResponse.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response = %v err=%v", connectResponse, err)
	}
	tunnel := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: upstreamHost, MinVersion: tls.VersionTLS12})
	if err := tunnel.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(tunnel, "POST /upload HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n", target, decoyToken, len(body)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(tunnel)
	interim, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("tunnel did not answer Expect: 100-continue: %v", err)
	}
	if interim.StatusCode != http.StatusContinue {
		t.Fatalf("interim status = %d, want 100 before the body is sent", interim.StatusCode)
	}
	if _, err := io.WriteString(tunnel, body); err != nil {
		t.Fatal(err)
	}
	final, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := final.Header.Get("X-Phase-Event-Id"); !strings.HasPrefix(got, "event-") {
		t.Fatalf("tunnelled response event ID = %q", got)
	}
	defer final.Body.Close()
	payload, _ := io.ReadAll(final.Body)
	if final.StatusCode != http.StatusOK || string(payload) != "ok" {
		t.Fatalf("final status = %d body=%q", final.StatusCode, payload)
	}
}
