package aiproxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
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

func TestLockedDefaultPortsAndOccupiedListenerDoesNotFallback(t *testing.T) {
	engine := New()
	if engine.ListenAddress != DefaultProxyListenAddress {
		t.Fatalf("proxy default = %q", engine.ListenAddress)
	}
	if DefaultProxyListenAddress != "127.0.0.1:9543" || DefaultPostgresListenAddress != "127.0.0.1:9544" {
		t.Fatalf("unexpected fixed ports: %q %q", DefaultProxyListenAddress, DefaultPostgresListenAddress)
	}

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	engine.ListenAddress = occupied.Addr().String()
	var started atomic.Bool
	engine.OnStarted = func(Endpoints) { started.Store(true) }
	console := httptest.NewServer(http.NotFoundHandler())
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	err = engine.Serve(context.Background(), emptyProxySession(t, client))
	if err == nil || !strings.Contains(err.Error(), "listen for Phase AI HTTP proxy") {
		t.Fatalf("occupied listener error = %v", err)
	}
	if started.Load() {
		t.Fatal("engine silently selected another port")
	}
}

func TestEngineRejectsRandomListenerPorts(t *testing.T) {
	for _, configure := range []func(*Engine){
		func(engine *Engine) { engine.ListenAddress = "127.0.0.1:0" },
		func(engine *Engine) { engine.PostgresListenAddress = "127.0.0.1:0" },
	} {
		engine := New()
		configure(engine)
		if err := engine.Ready(); err == nil || !strings.Contains(err.Error(), "port 0/random") {
			t.Fatalf("random listener validation error = %v", err)
		}
	}
}

func TestEnvironmentBindingMetadataChangeRequiresReprovision(t *testing.T) {
	base := agentapi.Connection{
		GrantID: "grant", ServiceType: "github", Protocol: "http",
		Hosts:            []agentapi.HostRule{{Match: "exact", Value: "api.github.com", Port: 443}},
		ConnectionConfig: map[string]any{"tenant": "github.com"}, Injection: agentapi.Injection{Action: "set_header"},
		EnvironmentBindings: []agentapi.EnvironmentBinding{{
			Name: "GITHUB_TOKEN", Action: agentapi.EnvironmentBindingSet, Source: agentapi.EnvironmentSourceDecoy,
			SourceField: "access_token", Sensitive: true, SystemManaged: true,
		}},
	}
	changed := base
	changed.EnvironmentBindings = append([]agentapi.EnvironmentBinding(nil), base.EnvironmentBindings...)
	changed.EnvironmentBindings[0].Name = "GH_TOKEN"
	if !classifyConfigChange([]*binding{{connection: base}}, []*binding{{connection: changed}}, nil, nil).reprovision {
		t.Fatal("changed environment binding metadata did not require process reprovision")
	}
	if classifyConfigChange([]*binding{{connection: base}}, []*binding{{connection: base}}, nil, nil).reprovision {
		t.Fatal("identical environment binding metadata required reprovision")
	}

	clone := func() agentapi.Connection {
		candidate := base
		candidate.Hosts = append([]agentapi.HostRule(nil), base.Hosts...)
		candidate.ConnectionConfig = map[string]any{"tenant": base.ConnectionConfig["tenant"]}
		candidate.EnvironmentBindings = append([]agentapi.EnvironmentBinding(nil), base.EnvironmentBindings...)
		return candidate
	}
	for name, mutate := range map[string]func(*agentapi.Connection){
		"service type": func(candidate *agentapi.Connection) { candidate.ServiceType = "gitlab" },
		"host":         func(candidate *agentapi.Connection) { candidate.Hosts[0].Value = "github.example.com" },
		"config":       func(candidate *agentapi.Connection) { candidate.ConnectionConfig["tenant"] = "github.example.com" },
		"injection":    func(candidate *agentapi.Connection) { candidate.Injection.Action = "replace_header" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := clone()
			mutate(&candidate)
			if !classifyConfigChange([]*binding{{connection: base}}, []*binding{{connection: candidate}}, nil, nil).reprovision {
				t.Fatalf("changed %s did not require process reprovision", name)
			}
		})
	}
}

// Discover shows the process-visible environment exactly as the proxy holds
// it: the same decoys, identifiers and binding metadata the Agent's processes
// were started with, and no value of the proxy's own.
func TestDiscoverShowsTheProcessVisibleEnvironmentTheProxyHolds(t *testing.T) {
	environmentBindings := []agentapi.EnvironmentBinding{{
		Name: "GITHUB_TOKEN", Action: agentapi.EnvironmentBindingSet, Source: agentapi.EnvironmentSourceDecoy,
		SourceField: "access_token", Sensitive: true, SystemManaged: true,
	}}
	held := agentapi.Connection{
		GrantID: "grant", ConnectionID: "connection", ServiceType: "github", Protocol: "http",
		Hosts:     []agentapi.HostRule{{Match: "exact", Value: "api.github.com", Port: 443}},
		Injection: agentapi.Injection{Action: "set_header"}, Identifiers: map[string]string{}, ConfigEnv: map[string]string{},
		DecoyMaterial: map[string]string{"access_token": "decoy"}, EnvironmentBindings: environmentBindings,
	}
	if err := json.Unmarshal([]byte(`{"GITHUB_TOKEN":"decoy"}`), &held.AgentEnv); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"access_token":"live-github-token-0123456789"}`), &held.SecretMaterial); err != nil {
		t.Fatal(err)
	}
	state := &runtimeState{
		generation: 4, configEnv: map[string]string{"SAFE": "value"},
		bindings: []*binding{{connection: held}}, runtimeCapability: "runtime-discover-capability",
	}
	discover, err := state.discover()
	if err != nil {
		t.Fatal(err)
	}
	if discover.SchemaVersion != agentapi.SchemaVersion || discover.ConfigGeneration != 4 || !reflect.DeepEqual(discover.ConfigEnv, state.configEnv) || len(discover.Connections) != 1 {
		t.Fatalf("discover = %+v", discover)
	}
	shown := discover.Connections[0]
	if shown.GrantID != "grant" || shown.ConnectionID != "connection" || !reflect.DeepEqual(shown.Hosts, held.Hosts) ||
		!reflect.DeepEqual(shown.Injection, held.Injection) || !reflect.DeepEqual(shown.DecoyMaterial, held.DecoyMaterial) ||
		!reflect.DeepEqual(shown.AgentEnv, map[string]string{"GITHUB_TOKEN": "decoy"}) || !reflect.DeepEqual(shown.EnvironmentBindings, environmentBindings) {
		t.Fatalf("discover shows %+v", shown)
	}
	environment, err := manifestProcessEnvironment(discover)
	if err != nil || environment.Set["GITHUB_TOKEN"] != "decoy" || environment.Set["SAFE"] != "value" {
		t.Fatalf("the environment discover describes = %+v, %v", environment, err)
	}
	// What is shown is a copy: changing it changes nothing the proxy holds.
	discover.ConfigEnv["SAFE"], shown.AgentEnv["GITHUB_TOKEN"] = "changed", "changed"
	if state.configEnv["SAFE"] != "value" || state.bindings[0].connection.AgentEnv.Clone()["GITHUB_TOKEN"] != "decoy" {
		t.Fatal("changing the discover answer changed the proxy's config")
	}
	encoded := string(mustJSON(t, discover))
	for _, withheld := range []string{"live-github-token-0123456789", "secretMaterial", "runtime-discover-capability"} {
		if strings.Contains(encoded, withheld) {
			t.Fatalf("discover shows %q: %s", withheld, encoded)
		}
	}
	if err := sanitizeManifestDiscover(discover, state.manifestForbiddenSecrets()); err != nil {
		t.Fatalf("a discover answer built from the held config was refused: %v", err)
	}
}

func TestUnboundTunnelClosesWhenSessionBecomesUnhealthy(t *testing.T) {
	console := httptest.NewServer(http.NotFoundHandler())
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	session := emptyProxySession(t, client)
	state, err := newRuntimeStateWithCapability(session, "runtime-only")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()

	clientProxy, clientPeer := net.Pipe()
	upstreamProxy, upstreamPeer := net.Pipe()
	defer clientPeer.Close()
	defer upstreamPeer.Close()
	stop := make(chan struct{})
	proxy := &httpProxy{state: state}
	go proxy.watchUnboundTunnel(context.Background(), clientProxy, upstreamProxy, stop, nil)

	state.setUnhealthy()
	_ = clientPeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := clientPeer.Read(make([]byte, 1)); err == nil {
		close(stop)
		t.Fatal("client side of unbound tunnel remained open")
	}
	_ = upstreamPeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := upstreamPeer.Read(make([]byte, 1)); err == nil {
		close(stop)
		t.Fatal("upstream side of unbound tunnel remained open")
	}
}

func TestEngineRuntimeCapabilityIsStablePerEngineAndDistinctAcrossEngines(t *testing.T) {
	engine := New()
	first, err := engine.processRuntimeCapability()
	if err != nil {
		t.Fatal(err)
	}
	second, err := engine.processRuntimeCapability()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.Reveal(), "phase_runtime_") || len(first.Reveal()) < 40 || first != second {
		t.Fatalf("an Engine's runtime capability was not stable: %d and %d characters", len(first.Reveal()), len(second.Reveal()))
	}
	fresh, err := New().processRuntimeCapability()
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Reveal() == "" || fresh == first {
		t.Fatal("a fresh Engine reused another's runtime capability")
	}
}

func TestLocalProxyAuthenticatesUnboundHTTPAndCONNECTBeforeEgress(t *testing.T) {
	console := httptest.NewServer(http.NotFoundHandler())
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	session := emptyProxySession(t, client)
	state, err := newRuntimeStateWithCapability(session, "runtime-only")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	var roundTrips, dials atomic.Int32
	proxy := &httpProxy{
		state: state,
		ca:    session.CA,
		unboundTransport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			roundTrips.Add(1)
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		}),
		unboundDial: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("unexpected dial")
		},
	}

	for name, credential := range map[string]string{"missing": "", "wrong": "wrong", "the run label": testRun} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://unbound.example/resource", nil)
			if credential != "" {
				setProxyCapability(request, credential)
			}
			response := httptest.NewRecorder()
			proxy.ServeHTTP(response, request)
			if response.Code != http.StatusProxyAuthRequired {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
	connect := httptest.NewRequest(http.MethodConnect, "http://proxy.invalid", nil)
	connect.Host = "unbound.example:443"
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, connect)
	if response.Code != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT status=%d", response.Code)
	}
	if roundTrips.Load() != 0 || dials.Load() != 0 {
		t.Fatalf("unauthenticated traffic reached egress: roundTrips=%d dials=%d", roundTrips.Load(), dials.Load())
	}

	authenticated := httptest.NewRequest(http.MethodGet, "http://unbound.example/resource", nil)
	setProxyCapability(authenticated, "runtime-only")
	response = httptest.NewRecorder()
	proxy.ServeHTTP(response, authenticated)
	if response.Code != http.StatusNoContent || roundTrips.Load() != 1 {
		t.Fatalf("authenticated status=%d roundTrips=%d", response.Code, roundTrips.Load())
	}
}

func TestManifestIsExactAuthenticatedAndNeverEgresses(t *testing.T) {
	const (
		runtimeCapability = "runtime-manifest-only"
		liveSecret        = "live-upstream-secret"
	)
	var configFetches, roundTrips, dials atomic.Int32
	var recordedMu sync.Mutex
	recorded := map[string]agentapi.Event{}
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		// The manifest is answered from the config the proxy holds, once it
		// has fetched it again: one config call, and no other.
		case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/runtime/config/"):
			configFetches.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"schemaVersion": 1, "run": testRun, "configGeneration": 1,
				"configEnv": map[string]string{"SAFE": "value"}, "connections": []any{},
			})
		case strings.HasSuffix(req.URL.Path, "/runtime/events/"):
			var batch agentapi.EventBatch
			_ = json.NewDecoder(req.Body).Decode(&batch)
			recordedMu.Lock()
			for _, event := range batch.Events {
				recorded[event.EventID] = event
			}
			recordedMu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"schemaVersion":1,"accepted":1,"duplicates":0}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer console.Close()
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	session := emptyProxySession(t, client)
	session.Config.ConfigEnv = map[string]string{"SAFE": "value"}
	state, err := newRuntimeStateWithCapability(session, runtimeCapability)
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	events, err := newEventBuffer(state, time.Hour, t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Stop()
	manifest := &manifestHandler{
		state: state, ca: session.CA, proxy: remoteapi.Endpoint{Host: "127.0.0.1", Port: 9543}, events: events,
		providerEnvironment: phaseproxy.ProcessEnvironmentPlan{
			Set: map[string]string{"SAFE": "value"}, Unset: []string{"PHASE_AGENT_TOKEN", "PHASE_SERVICE_TOKEN"},
		},
		processEnvironment: phaseproxy.ProcessEnvironmentPlan{
			Set: map[string]string{
				"SAFE": "value", "HTTP_PROXY": "http://phase:runtime-manifest-only@127.0.0.1:9543",
				"HTTPS_PROXY": "http://phase:runtime-manifest-only@127.0.0.1:9543", "PHASE_AI_CA_BUNDLE": "/stable/phase-ca-bundle.pem",
			},
			Unset: []string{"PHASE_AGENT_TOKEN", "PHASE_SERVICE_TOKEN"},
		},
	}
	proxy := &httpProxy{
		state: state, ca: session.CA, manifest: manifest, events: events,
		transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			roundTrips.Add(1)
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		}),
		unboundTransport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			roundTrips.Add(1)
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		}),
		unboundDial: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("reserved origin reached dial")
		},
	}

	request := httptest.NewRequest(http.MethodGet, ManifestURL, nil)
	setProxyCapability(request, runtimeCapability)
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("manifest status=%d body=%s", response.Code, response.Body.String())
	}
	var decoded remoteapi.ManifestResponse
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded.ProcessEnvironment, manifest.processEnvironment) {
		t.Fatalf("manifest process environment diverged from launch plan: got=%+v want=%+v", decoded.ProcessEnvironment, manifest.processEnvironment)
	}
	if decoded.SchemaVersion != agentapi.SchemaVersion || decoded.ConfigGeneration != 1 || decoded.Discover.ConfigEnv["SAFE"] != "value" {
		t.Fatalf("manifest = %+v", decoded)
	}
	for _, forbidden := range []string{liveSecret, "PRIVATE KEY", "secretMaterial", "session", testRun, "workflow-test"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("manifest leaked %q: %s", forbidden, response.Body.String())
		}
	}
	for _, required := range []string{
		`"status":"http://phase.invalid/v1/status"`,
		`"context":"http://phase.invalid/v1/context"`,
		`"createRequest":"http://phase.invalid/v1/requests"`,
		`"pollRequest":"http://phase.invalid/v1/requests/{requestId}"`,
		`"processEnvironment"`, `"SAFE":"value"`, `"HTTP_PROXY":"http://phase:runtime-manifest-only@127.0.0.1:9543"`,
		`"PHASE_AI_CA_BUNDLE":"/stable/phase-ca-bundle.pem"`, `"PHASE_AGENT_TOKEN"`, `"PHASE_SERVICE_TOKEN"`,
	} {
		if !strings.Contains(response.Body.String(), required) {
			t.Fatalf("manifest missing %q: %s", required, response.Body.String())
		}
	}
	if strings.Contains(response.Body.String(), `"refresh"`) {
		t.Fatalf("manifest still advertised manual refresh: %s", response.Body.String())
	}
	if configFetches.Load() != 1 || roundTrips.Load() != 0 || dials.Load() != 0 {
		t.Fatalf("manifest boundary calls config=%d roundTrips=%d dials=%d", configFetches.Load(), roundTrips.Load(), dials.Load())
	}

	invalid := []struct {
		name       string
		method     string
		target     string
		credential string
		status     int
		directHost string
	}{
		{name: "missing auth", method: http.MethodGet, target: ManifestURL, status: http.StatusProxyAuthRequired},
		{name: "wrong auth", method: http.MethodGet, target: ManifestURL, credential: "wrong", status: http.StatusProxyAuthRequired},
		{name: "wrong path", method: http.MethodGet, target: "http://phase.invalid/.well-known/other", credential: runtimeCapability, status: http.StatusNotFound},
		{name: "wrong method", method: http.MethodPost, target: ManifestURL, credential: runtimeCapability, status: http.StatusBadRequest},
		{name: "query", method: http.MethodGet, target: ManifestURL + "?x=1", credential: runtimeCapability, status: http.StatusBadRequest},
		{name: "alternate port", method: http.MethodGet, target: "http://phase.invalid:80/.well-known/agents", credential: runtimeCapability, status: http.StatusNotFound},
		{name: "direct origin", method: http.MethodGet, target: ManifestPath, credential: runtimeCapability, status: http.StatusBadRequest, directHost: ManifestHost},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, test.target, nil)
			if test.directHost != "" {
				req.Host = test.directHost
			}
			if test.credential != "" {
				setProxyCapability(req, test.credential)
			}
			recorder := httptest.NewRecorder()
			proxy.ServeHTTP(recorder, req)
			if recorder.Code != test.status {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, test.status, recorder.Body.String())
			}
		})
	}
	connect := &http.Request{
		Method: http.MethodConnect, Host: "phase.invalid:443", URL: &url.URL{}, Header: make(http.Header), RemoteAddr: "127.0.0.1:12345",
	}
	setProxyCapability(connect, runtimeCapability)
	response = httptest.NewRecorder()
	proxy.ServeHTTP(response, connect)
	if response.Code != http.StatusForbidden {
		t.Fatalf("reserved CONNECT status=%d body=%s", response.Code, response.Body.String())
	}
	if configFetches.Load() != 1 || roundTrips.Load() != 0 || dials.Load() != 0 {
		t.Fatalf("invalid manifest request escaped boundary: config=%d roundTrips=%d dials=%d", configFetches.Load(), roundTrips.Load(), dials.Load())
	}

	// The manifest that was served and the two requests without the proxy's
	// password are Phase's own plumbing and leave no event. The manifest
	// requests that were refused do.
	if err := events.Stop(); err != nil {
		t.Fatal(err)
	}
	recordedMu.Lock()
	defer recordedMu.Unlock()
	refusedManifests := map[string]bool{}
	for _, event := range recorded {
		if event.Outcome == "ok" || event.StatusCode == http.StatusOK || event.StatusCode == http.StatusProxyAuthRequired ||
			event.ProxyDecision == "auth_deny" || event.Reason == "agent_manifest" || event.Reason == "invalid_runtime_capability" {
			t.Errorf("an event was recorded for Phase's own plumbing: %+v", event)
		}
		if event.Host == ManifestHost && event.Path == ManifestPath && event.Reason == "unclassifiable_request" && event.Outcome == "denied" {
			refusedManifests[event.Method] = true
		}
	}
	if !refusedManifests[http.MethodPost] || !refusedManifests[http.MethodGet] {
		t.Fatalf("refused manifest requests were not recorded: %+v", recorded)
	}
}

func emptyProxySessionWithConfig(t *testing.T, client *agentapi.Client, config *agentapi.RuntimeConfig) *airuntime.ProxySession {
	t.Helper()
	base := emptyProxySession(t, client)
	if config.Run == "" {
		config.Run = testRun
	}
	base.Config = config
	return base
}

func setProxyCapability(request *http.Request, credential string) {
	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("phase:"+credential)))
}
