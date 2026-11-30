package aiproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
	"github.com/phasehq/cli/internal/remoteapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

func TestControlStatusIsAuthenticatedSafePrintableAndNoStore(t *testing.T) {
	console := httptest.NewServer(http.NotFoundHandler())
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	session := decodeTestSession(t, map[string]any{
		"schemaVersion": 1, "run": testRun,
		"configGeneration": 1, "configEnv": map[string]string{"SENSITIVE_CONFIG": "do-not-print"},
		"connections": []any{map[string]any{
			"grantId": "sensitive-grant", "connectionId": "connection-pg", "connectionName": "console-dev-pg",
			"credentialId": "sensitive-credential", "credentialName": "Postgres production", "credentialProvider": "postgres", "credentialRevision": "credential-v1", "serviceType": "postgres", "protocol": "postgres",
			"hosts":         []any{map[string]any{"match": "exact", "value": "sensitive.db.internal", "port": 5432}},
			"injection":     map[string]any{"action": "pg_handshake"},
			"identifiers":   map[string]string{"username": "sensitive-user"},
			"decoyMaterial": map[string]string{"password": "sensitive-decoy"}, "agentEnv": map[string]string{"PGPASSWORD": "sensitive-decoy"},
			"secretMaterial": map[string]string{"password": "sensitive-live-password"},
			"authorization":  map[string]any{"version": 1, "mode": "connection", "accessMode": "allow", "state": "allowed"},
		}},
	})
	ca, _, _, err := phaseproxy.GenerateCA(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(&airuntime.ProxySession{Envelope: testEnvelope(), Config: session, Client: client, CA: ca}, "runtime-status-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}

	request := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/status", nil)
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/status", nil)
	setProxyCapability(request, "runtime-status-capability")
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
	var response remoteapi.StatusResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.SchemaVersion != 1 || response.Kind != "phase.ai.status" || !response.SafeToPrint || len(response.Connections) != 1 {
		t.Fatalf("status projection=%+v", response)
	}
	connection := response.Connections[0]
	if connection.ConnectionID != "connection-pg" || connection.Name != "console-dev-pg" || connection.ServiceType != "postgres" ||
		connection.Protocol != "postgres" || connection.CredentialID != "sensitive-credential" || connection.CredentialName != "Postgres production" ||
		connection.CredentialProvider != "postgres" || connection.CredentialRevision != "credential-v1" || connection.State != "ready" || connection.ExpiresAt != nil {
		t.Fatalf("connection status=%+v", connection)
	}
	if response.Links != publicControlLinks() {
		t.Fatalf("status links=%+v", response.Links)
	}
	for _, forbidden := range []string{
		testRun, "workflow-test", "sensitive-grant", "sensitive.db.internal",
		"sensitive-user", "sensitive-decoy", "sensitive-live-password", "sensitive-approval", "sensitive-request", "SENSITIVE_CONFIG", "do-not-print",
		"hosts", "identifiers", "agentEnv", "decoyMaterial", "grantId", "workflowId", "caCertificate", "session",
	} {
		if strings.Contains(recorder.Body.String(), forbidden) {
			t.Fatalf("safe status leaked %q: %s", forbidden, recorder.Body.String())
		}
	}
	if strings.Contains(recorder.Body.String(), "refresh") {
		t.Fatalf("safe status advertised refresh: %s", recorder.Body.String())
	}
}

// envelopeOf decodes the envelope of a runtime call a fake Console received,
// and fails the test when the call is not the POST the contract names.
func envelopeOf(t *testing.T, request *http.Request, into any) {
	t.Helper()
	if request.Method != http.MethodPost || request.URL.RawQuery != "" {
		t.Errorf("runtime call = %s %s?%s", request.Method, request.URL.Path, request.URL.RawQuery)
	}
	for name := range request.Header {
		if strings.Contains(strings.ToLower(name), "session") {
			t.Errorf("runtime call sent the header %s", name)
		}
	}
	if err := json.NewDecoder(request.Body).Decode(into); err != nil {
		t.Errorf("runtime call body: %v", err)
	}
}

func TestControlCapabilitiesAreRegistryDerivedAndCredentialFree(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if !strings.HasSuffix(request.URL.Path, "/v1/agents/runtime/capabilities/") {
			http.NotFound(w, request)
			return
		}
		var envelope agentapi.RuntimeEnvelope
		if envelopeOf(t, request, &envelope); envelope.Run != testRun || envelope.WorkflowID != "workflow-test" || envelope.SchemaVersion != 1 || envelope.Refresh {
			t.Errorf("capabilities envelope = %+v", envelope)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schemaVersion":        1,
			"matcherSchemaVersion": 1,
			"kind":                 "phase.ai.capabilities",
			"services": []any{map[string]any{
				"serviceType": "postgres", "displayName": "PostgreSQL",
				"credentialProviders": []string{"postgres"},
				"clientMatchers":      []any{map[string]any{"kind": "executable", "values": []string{"psql"}}},
				"connectionIds":       []string{"connection-pg"},
			}},
		})
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, controlAccessConfigPayload(1), "runtime-capability")
	defer state.destroy()
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}

	request := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/capabilities", nil)
	setProxyCapability(request, "runtime-capability")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"serviceType":"postgres"`) ||
		strings.Contains(recorder.Body.String(), "pg-live") || strings.Contains(recorder.Body.String(), "runtime-capability") ||
		strings.Contains(recorder.Body.String(), "session") {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestControlContextAcceptsOnlyOneServiceType(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		var body struct {
			agentapi.RuntimeEnvelope
			ServiceType string `json:"serviceType"`
		}
		if envelopeOf(t, request, &body); !strings.HasSuffix(request.URL.Path, "/v1/agents/runtime/context/") || body.ServiceType != "postgres" || body.Run != testRun {
			http.NotFound(w, request)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 1, "serviceType": "postgres", "markdown": "PostgreSQL context"})
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, controlAccessConfigPayload(1), "runtime-context")
	defer state.destroy()
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}

	request := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/context?serviceType=postgres", nil)
	setProxyCapability(request, "runtime-context")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "PostgreSQL context") ||
		!strings.Contains(recorder.Body.String(), `"serviceType":"postgres"`) || strings.Contains(recorder.Body.String(), "session") {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/context?serviceType=postgres&serviceType=aws", nil)
	setProxyCapability(request, "runtime-context")
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "invalid_context_query") {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/context?serviceType="+strings.Repeat("p", 65), nil)
	setProxyCapability(request, "runtime-context")
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "invalid_context_query") {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

// Discover has no Console call of its own. The proxy fetches its config again
// and answers from what it then holds: every Connection as the Agent may see
// it, and none of the values the proxy keeps to itself.
func TestLocalDiscoverIsAnsweredFromTheHeldConfigAfterARefresh(t *testing.T) {
	refreshed := controlAccessConfigPayload(1)
	refreshed["expiredConnections"] = []any{map[string]any{"connectionId": "connection-old", "connectionName": "Old API", "serviceType": "http", "expiredAt": "2026-11-13T10:00:00Z"}}
	refreshed["agentKey"] = map[string]any{"wrappedKeyShare": "feedface"}
	client, fetches := configConsole(t, func(http.ResponseWriter) any { return refreshed })
	state := controlRuntimeState(t, client, controlAccessConfigPayload(1), "discover-runtime")
	defer state.destroy()
	state.decoys = newDecoyHistory()
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}

	recorder := controlGet(t, proxy, "discover-runtime", "/v1/discover")
	if recorder.Code != http.StatusOK || fetches.Load() != 1 {
		t.Fatalf("status=%d config fetches=%d body=%s", recorder.Code, fetches.Load(), recorder.Body.String())
	}
	var discover map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &discover); err != nil {
		t.Fatal(err)
	}
	connection := discover["connections"].([]any)[0].(map[string]any)
	if discover["schemaVersion"] != float64(1) || discover["configGeneration"] != float64(1) || connection["connectionId"] != "connection-pg" ||
		connection["decoyMaterial"].(map[string]any)["password"] != "pg-decoy" || connection["identifiers"].(map[string]any)["username"] != "db-user" ||
		connection["authorization"].(map[string]any)["state"] != "allowed" || len(discover["expiredConnections"].([]any)) != 1 {
		t.Fatalf("discover = %s", recorder.Body.String())
	}
	for _, withheld := range []string{
		"pg-live", "secretMaterial", "sealedMaterial", "agentKey", "wrappedKeyShare", "feedface", "secretGuard", "credentialEnvironment",
		"discover-runtime", testRun, "workflow-test", "session", "expiresAt\"",
	} {
		if strings.Contains(recorder.Body.String(), withheld) {
			t.Fatalf("discover shows %q: %s", withheld, recorder.Body.String())
		}
	}
}

// A refresh the proxy cannot use is not answered from the config it held
// before. One that would show a live value ends the proxy; one that fails for
// a moment only refuses this read.
func TestLocalDiscoverRefusesWhenItsRefreshFails(t *testing.T) {
	const live = "pg-live"
	leaking := controlAccessConfigPayload(2)
	leaking["configEnv"] = map[string]string{"UNSAFE": "prefix-" + live}
	for name, test := range map[string]struct {
		answer func(w http.ResponseWriter) any
		status int
		final  error
	}{
		"a config that shows a live value": {answer: func(http.ResponseWriter) any { return leaking }, status: http.StatusBadGateway, final: agentapi.ErrUnsafeAgentVisibleEnvironment},
		"the Console is unavailable": {answer: func(w http.ResponseWriter) any {
			w.WriteHeader(http.StatusServiceUnavailable)
			return map[string]any{"error": map[string]any{"code": "unavailable", "message": "unavailable", "retryable": true}}
		}, status: http.StatusServiceUnavailable},
		"access is revoked": {answer: func(w http.ResponseWriter) any {
			w.WriteHeader(http.StatusUnauthorized)
			return map[string]any{"error": map[string]any{"code": "agent_access_revoked", "message": "The Agent is disabled.", "retryable": false}}
		}, status: http.StatusUnauthorized, final: airuntime.ErrAccessRevoked},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := configConsole(t, test.answer)
			state := controlRuntimeState(t, client, controlAccessConfigPayload(1), "discover-runtime")
			defer state.destroy()
			state.decoys = newDecoyHistory()
			proxy := &httpProxy{state: state, control: &controlHandler{state: state}}
			recorder := controlGet(t, proxy, "discover-runtime", "/v1/discover")
			if recorder.Code != test.status || strings.Contains(recorder.Body.String(), live) || strings.Contains(recorder.Body.String(), "connection-pg") {
				t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			select {
			case fatal := <-state.fatal:
				if test.final == nil || !errors.Is(fatal, test.final) {
					t.Fatalf("the proxy ended with %v", fatal)
				}
			default:
				if test.final != nil {
					t.Fatal("the proxy kept running")
				}
				if err := state.availability(); err != nil {
					t.Fatalf("a read's failed refresh decided the proxy's health: %v", err)
				}
			}
		})
	}
}

func TestAWSCredentialRevisionHotSwapsLiveAccessKeyIDWithStableAgentPlan(t *testing.T) {
	const (
		fakeAccessKeyID = "AKIAPHASEDECOY000000"
		oldAccessKeyID  = "AKIAOLDLIVEEXAMPLE00"
		newAccessKeyID  = "AKIANEWLIVEEXAMPLE00"
	)
	console := httptest.NewServer(http.NotFoundHandler())
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	payload := func(generation int, revision, materialGeneration, liveAccessKeyID, fakeID string) map[string]any {
		return map[string]any{
			"schemaVersion": 1, "run": testRun,
			"configGeneration": generation, "configEnv": map[string]string{"AWS_REGION": "us-east-1"},
			"connections": []any{map[string]any{
				"grantId": "grant-aws", "connectionId": "connection-aws", "connectionName": "Production AWS", "credentialId": "credential-aws",
				"credentialName": "AWS - EC2, RDS, S3 full access", "credentialProvider": "aws", "credentialRevision": revision, "materialGeneration": materialGeneration,
				"serviceType": "aws", "protocol": "http", "hosts": []any{map[string]any{"match": "suffix", "value": ".amazonaws.com", "port": 443}},
				"injection":   map[string]any{"action": "aws_sigv4", "serviceFrom": "host", "regionFrom": "host", "valueFrom": map[string]any{"source": "credential", "fields": map[string]string{"accessKeyId": "access_key_id", "secretAccessKey": "secret_access_key"}}},
				"identifiers": map[string]string{"accessKeyId": fakeID}, "decoyMaterial": map[string]string{"secretAccessKey": "phase-decoy-secret"},
				"agentEnv":       map[string]string{"AWS_ACCESS_KEY_ID": fakeID, "AWS_SECRET_ACCESS_KEY": "phase-decoy-secret"},
				"secretMaterial": map[string]string{"accessKeyId": liveAccessKeyID, "secretAccessKey": "live-" + revision},
				"authorization":  map[string]any{"version": 1, "mode": "connection", "accessMode": "allow", "state": "allowed"},
			}},
		}
	}
	state := controlRuntimeState(t, client, payload(1, "credential-v1", "material-v1", oldAccessKeyID, fakeAccessKeyID), "runtime-only")
	defer state.destroy()
	oldBinding := state.bindings[0]
	inFlight, err := state.protocolBinding("grant-aws", "http")
	if err != nil {
		t.Fatal(err)
	}

	rotated := decodeTestSession(t, payload(2, "credential-v2", "material-v2", newAccessKeyID, fakeAccessKeyID))
	if err := state.replaceConfig(rotated); err != nil {
		t.Fatalf("live-only AWS rotation required a process restart: %v", err)
	}
	if _, retained := oldBinding.connection.SecretMaterial.Get("access_key_id"); retained {
		t.Fatal("superseded runtime state retained the old live AWS identity")
	}
	if retained, ok := inFlight.binding.connection.SecretMaterial.Get("access_key_id"); !ok || retained != oldAccessKeyID {
		t.Fatal("active request snapshot lost its immutable live AWS identity")
	}
	inFlight.release()
	if _, retained := inFlight.binding.connection.SecretMaterial.Get("access_key_id"); retained {
		t.Fatal("completed request snapshot retained the old live AWS identity")
	}
	binding, err := state.findBinding("sts.amazonaws.com", 443, "/")
	if err != nil {
		t.Fatal(err)
	}
	liveID, _ := binding.connection.SecretMaterial.Get("access_key_id")
	agentID, _ := binding.connection.AgentEnv.Get("AWS_ACCESS_KEY_ID")
	if liveID != newAccessKeyID || agentID != fakeAccessKeyID || binding.connection.CredentialRevision != "credential-v2" {
		t.Fatalf("rotation did not separate hot-swapped live ID from stable Agent ID: live=%q agent=%q revision=%q", liveID, agentID, binding.connection.CredentialRevision)
	}
	printable, err := json.Marshal(state.statusConnections(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(printable, []byte(oldAccessKeyID)) || bytes.Contains(printable, []byte(newAccessKeyID)) {
		t.Fatalf("printable status leaked an AWS live access-key ID: %s", printable)
	}

	changedAgentPlan := decodeTestSession(t, payload(3, "credential-v3", "material-v3", newAccessKeyID, "AKIAPHASEDECOY999999"))
	if err := state.replaceConfig(changedAgentPlan); !errors.Is(err, airuntime.ErrSessionReprovisionRequired) {
		t.Fatalf("changed Agent-visible AWS ID did not require restart: %v", err)
	}
}

func TestControlRequestWaitReturnsPollURLAndRefreshesCredentialUpdate(t *testing.T) {
	var approvalURL string
	initialPayload := controlAccessConfigPayload(1)
	refreshedPayload := controlAccessConfigPayload(2)
	var createCalls, pollCalls, refreshCalls atomic.Int32
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/requests/"):
			createCalls.Add(1)
			var body map[string]any
			_ = json.NewDecoder(req.Body).Decode(&body)
			// The proxy names its own Workflow on every request it sends.
			if body["workflowId"] != "workflow-test" {
				t.Errorf("create request workflowId = %v", body["workflowId"])
			}
			if body["kind"] == "setup" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schemaVersion": 1, "id": "request-credential", "status": "approved", "kind": "setup",
					"credentialProvider": "github", "credentialName": "GitHub production", "serviceType": "github", "credentialId": "credential-github",
					"connectionId": "connection-github", "grantId": "grant-github", "runtimeAction": "restart_required",
				})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"request-1","approvalUrl":"`+approvalURL+`","status":"pending","kind":"credential_update","credentialId":"credential-pg","credentialProvider":"postgres","credentialName":"Postgres production","connectionId":"connection-pg","grantId":"grant-pg"}`)
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/requests/request-1/"):
			if req.URL.RawQuery != "" {
				t.Errorf("poll query = %q", req.URL.RawQuery)
			}
			pollCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "request-1", "status": "approved", "kind": "credential_update", "credentialId": "credential-pg", "credentialProvider": "postgres", "credentialName": "Postgres production", "connectionId": "connection-pg", "grantId": "grant-pg",
				"approvalUrl": approvalURL,
			})
		case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/runtime/config/"):
			refreshCalls.Add(1)
			_ = json.NewEncoder(w).Encode(refreshedPayload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer console.Close()
	approvalURL = console.URL + "/Agent%20REST%20org/agents/requests?request=request-1&action=setup"
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, initialPayload, "runtime-wait-capability")
	defer state.destroy()
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}
	approvalURLJSON := strings.ReplaceAll(approvalURL, "&", `\u0026`)

	request := httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests", strings.NewReader(`{"kind":"credential_update","connectionId":"connection-pg","credentialId":"credential-pg","credentialProvider":"postgres","credentialName":"Postgres production","markdown":"update database credential"}`))
	request.Header.Set("Content-Type", "application/json")
	setProxyCapability(request, "runtime-wait-capability")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated || !strings.Contains(recorder.Body.String(), `"pollUrl":"http://phase.invalid/v1/requests/request-1"`) ||
		!strings.Contains(recorder.Body.String(), `"approvalUrl":"`+approvalURLJSON+`"`) ||
		pollCalls.Load() != 0 || refreshCalls.Load() != 0 {
		t.Fatalf("non-wait response status=%d polls=%d refreshes=%d body=%s", recorder.Code, pollCalls.Load(), refreshCalls.Load(), recorder.Body.String())
	}

	previousInterval := controlPollInterval
	controlPollInterval = time.Millisecond
	t.Cleanup(func() { controlPollInterval = previousInterval })
	request = httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests?wait=1", strings.NewReader(`{"kind":"credential_update","connectionId":"connection-pg","credentialId":"credential-pg","credentialProvider":"postgres","credentialName":"Postgres production","markdown":"update database credential"}`))
	request.Header.Set("Content-Type", "application/json")
	setProxyCapability(request, "runtime-wait-capability")
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusCreated || !strings.Contains(recorder.Body.String(), `"status":"approved"`) ||
		!strings.Contains(recorder.Body.String(), `"runtimeAction":"retry"`) ||
		!strings.Contains(recorder.Body.String(), `"approvalUrl":"`+approvalURLJSON+`"`) ||
		strings.Contains(recorder.Body.String(), "pollUrl") || pollCalls.Load() != 1 || refreshCalls.Load() != 1 || createCalls.Load() != 2 {
		t.Fatalf("wait response status=%d creates=%d polls=%d refreshes=%d body=%s", recorder.Code, createCalls.Load(), pollCalls.Load(), refreshCalls.Load(), recorder.Body.String())
	}
	boundaryRequest := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/requests/request-1?wait=300", nil)
	if wait, err := controlWait(boundaryRequest); err != nil || wait != 300*time.Second {
		t.Fatalf("maximum control wait = %s, err=%v", wait, err)
	}
	for _, target := range []string{
		phaseproxy.ControlURL + "/v1/requests?wait=301",
		phaseproxy.ControlURL + "/v1/requests?wait=1&other=1",
		phaseproxy.ControlURL + "/v1/requests?wait=1&wait=2",
	} {
		request = httptest.NewRequest(http.MethodPost, target, bytes.NewReader([]byte(`{"kind":"credential_update","connectionId":"connection-pg","credentialId":"credential-pg","credentialProvider":"postgres","credentialName":"Postgres production","markdown":"update database credential"}`)))
		request.Header.Set("Content-Type", "application/json")
		setProxyCapability(request, "runtime-wait-capability")
		recorder = httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "0 through 300") {
			t.Fatalf("invalid wait %q status=%d body=%s", target, recorder.Code, recorder.Body.String())
		}
	}
	if createCalls.Load() != 2 {
		t.Fatalf("invalid wait reached backend: creates=%d", createCalls.Load())
	}

	request = httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/requests?wait=1", strings.NewReader(`{"kind":"setup","credentialProvider":"github","credentialName":"GitHub production","serviceType":"github","markdown":"need an API key"}`))
	request.Header.Set("Content-Type", "application/json")
	setProxyCapability(request, "runtime-wait-capability")
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"kind":"setup"`) ||
		!strings.Contains(recorder.Body.String(), `"credentialId":"credential-github"`) ||
		!strings.Contains(recorder.Body.String(), `"connectionId":"connection-github"`) ||
		!strings.Contains(recorder.Body.String(), `"grantId":"grant-github"`) ||
		!strings.Contains(recorder.Body.String(), `"runtimeAction":"restart_required"`) || refreshCalls.Load() != 1 {
		t.Fatalf("credential approval triggered connection refresh: status=%d refreshes=%d body=%s", recorder.Code, refreshCalls.Load(), recorder.Body.String())
	}
	select {
	case err := <-state.fatal:
		if !errors.Is(err, airuntime.ErrSessionReprovisionRequired) {
			t.Fatalf("credential fulfillment fatal error = %v", err)
		}
	default:
		t.Fatal("credential fulfillment did not require process reprovision")
	}
}

// While a call waits the Console is asked every five seconds, and for a
// minute in all: each ask counts against the plan's rate limit.
func TestTheConsoleIsAskedEveryFiveSecondsForAMinute(t *testing.T) {
	if defaultControlPollInterval != 5*time.Second || controlWaitWindow != time.Minute {
		t.Fatalf("poll interval %s, wait window %s", defaultControlPollInterval, controlWaitWindow)
	}
	previousInterval := controlPollInterval
	controlPollInterval = 0
	t.Cleanup(func() { controlPollInterval = previousInterval })
	if pollInterval() != 5*time.Second {
		t.Fatalf("fallback poll interval = %s", pollInterval())
	}
}

func TestApprovedCredentialReplayOnFreshRuntimeReturnsRetryWithoutReprovision(t *testing.T) {
	console := httptest.NewServer(http.NotFoundHandler())
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, controlAccessConfigPayload(1), "runtime-capability")
	defer state.destroy()
	handler := &controlHandler{state: state}
	request := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/requests/request-credential", nil)
	response, err := handler.finishRequestWithin(request, &agentapi.RequestResponse{
		SchemaVersion: agentapi.SchemaVersion, ID: "request-credential", Status: "approved", Kind: "setup",
		CredentialProvider: "postgres", CredentialName: "Postgres production", ServiceType: "postgres", CredentialID: "credential-pg",
		ConnectionID: "connection-pg", GrantID: "grant-pg", RuntimeAction: agentapi.RequestRuntimeActionRestartRequired,
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if response.RuntimeAction != agentapi.RequestRuntimeActionRetry {
		t.Fatalf("runtime action = %q, want retry", response.RuntimeAction)
	}
	handler.applyRequestRuntimeAction(response, nil)
	select {
	case fatal := <-state.fatal:
		t.Fatalf("fresh runtime was terminated on approved request replay: %v", fatal)
	default:
	}
}

func TestValidApprovalURL(t *testing.T) {
	const requestID = "request-1"
	for _, test := range []struct {
		name        string
		value       string
		requestKind string
		want        bool
	}{
		{name: "canonical encoded organisation", value: "https://console.example/R%26D%20%2F%20Ops/agents/requests?request=request-1", requestKind: "setup", want: true},
		{name: "arbitrary canonical https origin", value: "https://ui.other-origin.example/phase/agents/requests?request=request-1", requestKind: "credential_update", want: true},
		{name: "loopback development", value: "http://localhost:3000/phase/agents/requests?request=request-1", requestKind: "setup", want: true},
		{name: "setup fulfillment action", value: "https://console.example/phase/agents/requests?request=request-1&action=setup", requestKind: "setup", want: true},
		{name: "setup fulfillment action on update", value: "https://console.example/phase/agents/requests?request=request-1&action=setup", requestKind: "credential_update", want: true},
		{name: "setup action on unknown request kind", value: "https://console.example/phase/agents/requests?request=request-1&action=setup", requestKind: "unsupported"},
		{name: "plain link on unknown request kind", value: "https://console.example/phase/agents/requests?request=request-1", requestKind: "unsupported"},
		{name: "unknown credential action", value: "https://console.example/phase/agents/requests?request=request-1&action=create", requestKind: "setup"},
		{name: "non-loopback http", value: "http://console.example/phase/agents/requests?request=request-1", requestKind: "setup"},
		{name: "credentials", value: "https://user:password@console.example/phase/agents/requests?request=request-1", requestKind: "setup"},
		{name: "wrong route", value: "https://console.example/phase/agents/all?request=request-1", requestKind: "setup"},
		{name: "wrong request", value: "https://console.example/phase/agents/requests?request=request-2", requestKind: "setup"},
		{name: "extra query", value: "https://console.example/phase/agents/requests?request=request-1&token=secret", requestKind: "setup"},
		{name: "fragment", value: "https://console.example/phase/agents/requests?request=request-1#secret", requestKind: "setup"},
		{name: "non web scheme", value: "javascript:alert(1)", requestKind: "setup"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validApprovalURL(test.value, requestID, test.requestKind); got != test.want {
				t.Fatalf("validApprovalURL(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestPendingRequestRequiresApprovalURL(t *testing.T) {
	err := validateRequestApprovalURL(&agentapi.RequestResponse{
		ID: "request-1", Status: "pending",
	}, "request-1", true)
	if err == nil || !strings.Contains(err.Error(), "without an approval URL") {
		t.Fatalf("missing pending approval URL error = %v", err)
	}
	if err := validateRequestApprovalURL(&agentapi.RequestResponse{
		ID: "request-1", Status: "approved",
	}, "request-1", true); err != nil {
		t.Fatalf("resolved response unexpectedly required approval URL: %v", err)
	}
}

func TestControlPollRejectsChangedApprovalURL(t *testing.T) {
	payload := controlAccessConfigPayload(1)
	var approvalURL string
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/requests/"):
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "request-1",
				"status":      "pending",
				"approvalUrl": approvalURL,
			})
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/requests/request-1/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "request-1",
				"status":      "pending",
				"approvalUrl": "https://console.example/phase/agents/requests?request=request-2",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer console.Close()
	approvalURL = console.URL + "/phase/agents/requests?request=request-1"
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, payload, "runtime-invalid-approval-url")
	defer state.destroy()
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}
	previousInterval := controlPollInterval
	controlPollInterval = time.Millisecond
	t.Cleanup(func() { controlPollInterval = previousInterval })

	request := httptest.NewRequest(
		http.MethodPost,
		phaseproxy.ControlURL+"/v1/requests?wait=1",
		strings.NewReader(`{"kind":"credential_update","connectionId":"connection-pg","credentialId":"credential-pg","credentialProvider":"postgres","credentialName":"Postgres production","markdown":"update database credential"}`),
	)
	request.Header.Set("Content-Type", "application/json")
	setProxyCapability(request, "runtime-invalid-approval-url")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadGateway || strings.Contains(recorder.Body.String(), "console.example") {
		t.Fatalf("invalid changed approval URL was relayed: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestApprovedCredentialUpdateRefreshFailureFailsClosed(t *testing.T) {
	payload := controlAccessConfigPayload(1)
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/requests/request-1/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "request-1", "status": "approved", "kind": "credential_update", "credentialId": "credential-pg", "credentialProvider": "postgres", "credentialName": "Postgres production", "connectionId": "connection-pg", "grantId": "grant-pg",
			})
		case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/runtime/config/"):
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"code":"agent_config_unavailable","message":"unavailable","retryable":true,"details":{}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, payload, "runtime-failed-refresh-capability")
	defer state.destroy()
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}

	request := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/requests/request-1", nil)
	setProxyCapability(request, "runtime-failed-refresh-capability")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadGateway || !strings.Contains(recorder.Body.String(), `"code":"approved_request_refresh_failed"`) {
		t.Fatalf("failed approval refresh status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if state.availability() == nil {
		t.Fatal("failed approval refresh left the proxy available")
	}
}

func TestApprovedCredentialUpdateRefreshRejectsSubstitutedTarget(t *testing.T) {
	for _, test := range []struct {
		name              string
		malformedResponse bool
		config            func() map[string]any
	}{
		{
			name: "credential maps to a different identity",
			config: func() map[string]any {
				payload := controlAccessConfigPayload(2)
				connections := payload["connections"].([]any)
				connections[0].(map[string]any)["credentialId"] = "credential-substituted"
				return payload
			},
		},
		{
			name: "grant maps to a different connection",
			config: func() map[string]any {
				payload := controlAccessConfigPayload(2)
				connections := payload["connections"].([]any)
				connections[0].(map[string]any)["connectionId"] = "connection-substituted"
				return payload
			},
		},
		{
			name:              "approved response omits target mapping",
			malformedResponse: true,
			config: func() map[string]any {
				return controlAccessConfigPayload(2)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			initial := controlAccessConfigPayload(1)
			refreshed := test.config()
			var refreshCalls atomic.Int32
			console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch {
				case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/requests/request-1/"):
					connectionID, grantID := "connection-pg", "grant-pg"
					if test.malformedResponse {
						connectionID, grantID = "", ""
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id": "request-1", "status": "approved", "kind": "credential_update", "credentialId": "credential-pg", "credentialProvider": "postgres", "credentialName": "Postgres production", "connectionId": connectionID, "grantId": grantID,
					})
				case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/runtime/config/"):
					refreshCalls.Add(1)
					_ = json.NewEncoder(w).Encode(refreshed)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer console.Close()
			client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
			if err != nil {
				t.Fatal(err)
			}
			state := controlRuntimeState(t, client, initial, "runtime-target-check-capability")
			defer state.destroy()
			proxy := &httpProxy{state: state, control: &controlHandler{state: state}}

			request := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/requests/request-1", nil)
			setProxyCapability(request, "runtime-target-check-capability")
			recorder := httptest.NewRecorder()
			proxy.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusBadGateway || !strings.Contains(recorder.Body.String(), `"code":"approved_request_refresh_failed"`) {
				t.Fatalf("inactive target status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			if state.availability() == nil {
				t.Fatal("inactive or substituted approval target left the proxy available")
			}
			if test.malformedResponse && refreshCalls.Load() != 0 {
				t.Fatalf("malformed approval response triggered %d config refreshes", refreshCalls.Load())
			}
		})
	}
}

func TestControlPollWaitDeadlineAndCallerCancellation(t *testing.T) {
	previousInterval := controlPollInterval
	controlPollInterval = time.Millisecond
	t.Cleanup(func() { controlPollInterval = previousInterval })

	for _, test := range []struct {
		name       string
		cancel     bool
		wantStatus int
	}{
		{name: "local wait deadline returns pending", wantStatus: http.StatusOK},
		{name: "caller cancellation aborts", cancel: true, wantStatus: http.StatusBadGateway},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := controlAccessConfigPayload(1)
			blocked := make(chan struct{}, 1)
			backendCanceled := make(chan struct{}, 1)
			console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || !strings.HasSuffix(req.URL.Path, "/requests/request-1/") {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				blocked <- struct{}{}
				<-req.Context().Done()
				backendCanceled <- struct{}{}
			}))
			defer console.Close()
			client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
			if err != nil {
				t.Fatal(err)
			}
			state := controlRuntimeState(t, client, payload, "runtime-poll-wait-capability")
			defer state.destroy()
			proxy := &httpProxy{state: state, control: &controlHandler{state: state}}
			request := httptest.NewRequest(http.MethodGet, phaseproxy.ControlURL+"/v1/requests/request-1?wait=1", nil)
			setProxyCapability(request, "runtime-poll-wait-capability")
			if test.cancel {
				ctx, cancel := context.WithCancel(request.Context())
				request = request.WithContext(ctx)
				go func() {
					<-blocked
					cancel()
				}()
			}
			started := time.Now()
			recorder := httptest.NewRecorder()
			proxy.ServeHTTP(recorder, request)
			elapsed := time.Since(started)
			if recorder.Code != test.wantStatus {
				t.Fatalf("poll wait status=%d want=%d body=%s", recorder.Code, test.wantStatus, recorder.Body.String())
			}
			select {
			case <-backendCanceled:
			case <-time.After(time.Second):
				t.Fatal("in-flight backend poll was not canceled")
			}
			if test.cancel {
				if strings.Contains(recorder.Body.String(), "pollUrl") || elapsed >= time.Second {
					t.Fatalf("caller cancellation was converted to pending or delayed: elapsed=%s body=%s", elapsed, recorder.Body.String())
				}
			} else {
				if elapsed < 900*time.Millisecond || elapsed > 1500*time.Millisecond ||
					!strings.Contains(recorder.Body.String(), `"status":"pending"`) || !strings.Contains(recorder.Body.String(), `"pollUrl":"http://phase.invalid/v1/requests/request-1"`) {
					t.Fatalf("local wait bound elapsed=%s body=%s", elapsed, recorder.Body.String())
				}
			}
		})
	}
}

func TestControlRefreshAcceptsZeroBodyAndEmptyObject(t *testing.T) {
	payload := controlAccessConfigPayload(1)
	responsePayload := controlAccessConfigPayload(1)
	var refreshCalls atomic.Int32
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/runtime/config/") {
			refreshCalls.Add(1)
			_ = json.NewEncoder(w).Encode(responsePayload)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state := controlRuntimeState(t, client, payload, "runtime-refresh-capability")
	defer state.destroy()
	proxy := &httpProxy{state: state, control: &controlHandler{state: state}}

	for _, body := range []string{"", "{}", " \n { } \t"} {
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		request := httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/refresh", reader)
		setProxyCapability(request, "runtime-refresh-capability")
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		// The reply names the config generation and nothing of a session.
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != `{"schemaVersion":1,"configGeneration":1,"refreshed":true}` {
			t.Fatalf("refresh body=%q status=%d response=%s", body, recorder.Code, recorder.Body.String())
		}
	}
	for _, body := range []string{"null", "[]", `{"unexpected":true}`, "{} {}"} {
		request := httptest.NewRequest(http.MethodPost, phaseproxy.ControlURL+"/v1/refresh", strings.NewReader(body))
		setProxyCapability(request, "runtime-refresh-capability")
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("invalid refresh body=%q status=%d response=%s", body, recorder.Code, recorder.Body.String())
		}
	}
	if refreshCalls.Load() != 3 {
		t.Fatalf("refresh backend calls=%d", refreshCalls.Load())
	}
}

func TestRuntimeConfigRefreshesAreSerialized(t *testing.T) {
	var calls, active, maximum atomic.Int32
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || !strings.HasSuffix(req.URL.Path, "/runtime/config/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		calls.Add(1)
		current := active.Add(1)
		defer active.Add(-1)
		for {
			observed := maximum.Load()
			if current <= observed || maximum.CompareAndSwap(observed, current) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schemaVersion": 1, "run": testRun, "configGeneration": 1,
			"configEnv": map[string]string{}, "connections": []any{},
		})
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "runtime-serialized-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()

	var wait sync.WaitGroup
	errors := make(chan error, 2)
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := state.refreshConfig(t.Context())
			errors <- err
		}()
	}
	wait.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 || maximum.Load() != 1 {
		t.Fatalf("refresh calls=%d maximum concurrent=%d", calls.Load(), maximum.Load())
	}
}

func controlAccessConfigPayload(generation int) map[string]any {
	authorization := map[string]any{
		"version": 1, "mode": "connection", "accessMode": "allow", "state": "allowed",
	}
	return map[string]any{
		"schemaVersion": 1, "run": testRun,
		"configGeneration": generation, "configEnv": map[string]string{},
		"connections": []any{withProviderRules(map[string]any{
			"grantId": "grant-pg", "connectionId": "connection-pg", "connectionName": "console-dev-pg", "credentialId": "credential-pg",
			"credentialName": "Postgres production", "credentialProvider": "postgres", "credentialRevision": "credential-v1", "materialGeneration": "material-v1",
			"serviceType": "postgres", "protocol": "postgres",
			"hosts":     []any{map[string]any{"match": "exact", "value": "db.example", "port": 5432}},
			"injection": map[string]any{"action": "pg_handshake"}, "identifiers": map[string]string{"username": "db-user"},
			"decoyMaterial": map[string]string{"password": "pg-decoy"}, "agentEnv": map[string]string{},
			"secretMaterial": map[string]string{"username": "db-user", "password": "pg-live"}, "authorization": authorization,
		})},
	}
}

func controlRuntimeState(t *testing.T, client *agentapi.Client, payload map[string]any, capability string) *runtimeState {
	t.Helper()
	session := decodeTestSession(t, payload)
	ca, _, _, err := phaseproxy.GenerateCA(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	state, err := newRuntimeStateWithCapability(&airuntime.ProxySession{Envelope: testEnvelope(), Config: session, Client: client, CA: ca}, agentapi.SensitiveString(capability))
	if err != nil {
		t.Fatal(err)
	}
	return state
}
