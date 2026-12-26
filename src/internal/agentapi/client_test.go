package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/devicekey"
	"github.com/phasehq/golang-sdk/v2/phase/network"
)

func testToken(prefix string, version int, lookup string) string {
	if lookup == "" {
		lookup = strings.Repeat("a", 64)
	}
	return fmt.Sprintf("%s:v%d:%s:%s:%s:%s", prefix, version, lookup,
		strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64))
}

func TestParseDurableTokenCompatibility(t *testing.T) {
	tests := []struct {
		token string
		want  TokenType
	}{
		{testToken("pss_user", 1, ""), TokenUser},
		{testToken("pss_service", 2, ""), TokenServiceAccount},
		{testToken("pss_agent", 1, ""), TokenAgent},
	}
	for _, test := range tests {
		got, lookup, err := ParseDurableToken(test.token)
		if err != nil {
			t.Fatalf("ParseDurableToken(%s): %v", test.want, err)
		}
		if got != test.want || len(lookup) != 64 {
			t.Fatalf("got (%s, %q), want (%s, 64-byte lookup)", got, lookup, test.want)
		}
	}
	for _, invalid := range []string{
		"",
		"pss_agent:v1:" + strings.Repeat("a:", 4) + "a",
		"pss_agent:v1:" + strings.Repeat("a", 64),
		testToken("pss_agent", 2, ""),
		testToken("pss_user", 2, ""),
		testToken("pss_service", 1, ""),
		"pss_user:v1:not-hex",
	} {
		if _, _, err := ParseDurableToken(invalid); err == nil {
			t.Fatalf("expected invalid token rejection for %q", invalid)
		}
	}
}

func TestClientBypassesDataPlaneProxyInsideManagedChild(t *testing.T) {
	t.Setenv("PHASE_AI_ENABLED", "1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	client, err := NewClient("https://console.phase.dev", testToken("pss_agent", 1, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := devicekey.Unwrap(client.httpClient.Transport).(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatal("Agent control-plane client would send durable auth through the data-plane proxy")
	}
}

func TestClientSendsCapturedSharedUserAgentOnEveryAgentRoute(t *testing.T) {
	previousUserAgent := network.GetUserAgent()
	network.SetUserAgent("phase-cli/test shared-agent-api")
	t.Cleanup(func() { network.SetUserAgent(previousUserAgent) })

	var routes []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != "phase-cli/test shared-agent-api" {
			t.Errorf("%s %s User-Agent = %q", r.Method, r.URL.Path, got)
		}
		routes = append(routes, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	// NewClient deliberately captures the process identity so a later mutation
	// of the SDK global cannot change a running proxy's attribution.
	network.SetUserAgent("phase-cli/changed-after-client-construction")

	ctx := context.Background()
	envelope := testEnvelope("")
	_, _ = client.Identity(ctx)
	_, _ = client.FetchConfig(ctx, envelope)
	_, _ = client.Context(ctx, envelope, "")
	_, _ = client.Context(ctx, envelope, "aws")
	_, _ = client.Capabilities(ctx, envelope)
	_, _ = client.CreateRequest(ctx, "", CreateRequestRequest{Kind: "setup", ServiceType: "aws", CredentialProvider: "aws", CredentialName: "AWS", Markdown: "need connection"})
	_, _ = client.PollRequest(ctx, "request-123")
	_, _ = client.ListPendingRequests(ctx, "")
	_, _ = client.CancelRequest(ctx, "request-123")
	_, _ = client.ShipEvents(ctx, envelope, EventBatch{})

	want := []string{
		"GET /service/public/v1/agents/identity/",
		"POST /service/public/v1/agents/runtime/config/",
		"POST /service/public/v1/agents/runtime/context/",
		"POST /service/public/v1/agents/runtime/context/",
		"POST /service/public/v1/agents/runtime/capabilities/",
		"POST /service/public/v1/agents/requests/",
		"GET /service/public/v1/agents/requests/request-123/",
		"GET /service/public/v1/agents/requests/",
		"POST /service/public/v1/agents/requests/request-123/cancel/",
		"POST /service/public/v1/agents/runtime/events/",
	}
	if fmt.Sprint(routes) != fmt.Sprint(want) {
		t.Fatalf("routes = %v, want %v", routes, want)
	}
}

// Every runtime call says who is calling with the token alone, and carries
// the envelope in its body. A request call names its Workflow and carries
// nothing of the proxy's run.
func TestRuntimeCallsCarryTheEnvelopeAndNoOtherCredential(t *testing.T) {
	type call struct {
		route string
		body  map[string]any
	}
	var calls []call
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer User "+strings.Repeat("a", 64) {
			t.Errorf("%s authorization = %q", r.URL.Path, got)
		}
		for name := range r.Header {
			if strings.Contains(strings.ToLower(name), "session") {
				t.Errorf("%s sent the header %s", r.URL.Path, name)
			}
		}
		var body map[string]any
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("%s body: %v", r.URL.Path, err)
			}
		}
		calls = append(calls, call{route: r.Method + " " + strings.TrimPrefix(r.URL.RequestURI(), "/service/public/v1/agents"), body: body})
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/runtime/config/"):
			_, _ = w.Write([]byte(`{"schemaVersion":1,"run":"` + testRun + `","configGeneration":4,"configEnv":{},"connections":[]}`))
		case strings.HasSuffix(r.URL.Path, "/runtime/context/"):
			serviceType, _ := body["serviceType"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"schemaVersion": 1, "serviceType": serviceType, "markdown": "context"})
		case strings.HasSuffix(r.URL.Path, "/runtime/capabilities/"):
			_, _ = w.Write([]byte(`{"schemaVersion":1,"matcherSchemaVersion":1,"kind":"phase.ai.capabilities","services":[]}`))
		case strings.HasSuffix(r.URL.Path, "/runtime/events/"):
			_, _ = w.Write([]byte(`{"schemaVersion":1,"batchId":"batch-1","accepted":1,"duplicates":0}`))
		case strings.HasSuffix(r.URL.Path, "/requests/") && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"schemaVersion":1,"requests":[]}`))
		default:
			_, _ = w.Write([]byte(`{"schemaVersion":1,"id":"request-123","status":"pending"}`))
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, testToken("pss_user", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	envelope := RuntimeEnvelope{
		WorkflowID: "workflow-123", Run: testRun, HarnessLabel: "claude-code",
		Client: ClientCapabilities{Name: "phase-cli", Version: "test", SupportedSchemaVersions: []int{1}, Protocols: []string{"http"}, InjectionActions: []string{"set_header"}, Features: []string{"a_feature"}},
	}
	config, err := client.FetchConfig(ctx, envelope)
	if err != nil || config.ConfigGeneration != 4 || config.Run != testRun {
		t.Fatalf("FetchConfig = %+v, %v", config, err)
	}
	if response, err := client.Context(ctx, envelope, ""); err != nil || response.Markdown != "context" || response.ServiceType != "" {
		t.Fatalf("Context = %+v, %v", response, err)
	}
	if response, err := client.Context(ctx, envelope, " AWS "); err != nil || response.ServiceType != "aws" {
		t.Fatalf("Context for a service = %+v, %v", response, err)
	}
	if response, err := client.Capabilities(ctx, envelope); err != nil || response.Validate() != nil {
		t.Fatalf("Capabilities = %+v, %v", response, err)
	}
	if response, err := client.ShipEvents(ctx, envelope, EventBatch{BatchID: "batch-1", Events: []Event{{EventID: "event-1"}}}); err != nil || response.Accepted != 1 {
		t.Fatalf("ShipEvents = %+v, %v", response, err)
	}
	if _, err := client.CreateRequest(ctx, "workflow-123", CreateRequestRequest{Kind: "setup", ServiceType: "aws", CredentialProvider: "aws", CredentialName: "AWS", Markdown: "need AWS"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListPendingRequests(ctx, "workflow-123"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PollRequest(ctx, "request-123"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CancelRequest(ctx, "request-123"); err != nil {
		t.Fatal(err)
	}

	wantRoutes := []string{
		"POST /runtime/config/", "POST /runtime/context/", "POST /runtime/context/", "POST /runtime/capabilities/", "POST /runtime/events/",
		"POST /requests/", "GET /requests/?workflowId=workflow-123", "GET /requests/request-123/", "POST /requests/request-123/cancel/",
	}
	if len(calls) != len(wantRoutes) {
		t.Fatalf("calls = %+v", calls)
	}
	for index, want := range wantRoutes {
		if calls[index].route != want {
			t.Errorf("call %d = %s, want %s", index, calls[index].route, want)
		}
	}
	for _, made := range calls[:5] {
		client, _ := made.body["client"].(map[string]any)
		if made.body["schemaVersion"] != float64(1) || made.body["workflowId"] != "workflow-123" || made.body["run"] != testRun ||
			made.body["harnessLabel"] != "claude-code" || client["name"] != "phase-cli" || len(client["features"].([]any)) != 1 {
			t.Errorf("%s envelope = %v", made.route, made.body)
		}
	}
	if _, scoped := calls[1].body["serviceType"]; scoped || calls[2].body["serviceType"] != "aws" {
		t.Errorf("context bodies = %v, %v", calls[1].body, calls[2].body)
	}
	if calls[4].body["batchId"] != "batch-1" || len(calls[4].body["events"].([]any)) != 1 {
		t.Errorf("events body = %v", calls[4].body)
	}
	if create := calls[5].body; create["workflowId"] != "workflow-123" || create["run"] != nil || create["client"] != nil {
		t.Errorf("create request body = %v", create)
	}
	if len(calls[8].body) != 0 {
		t.Errorf("cancel body = %v, want an empty object", calls[8].body)
	}
}

// A person's login must say which Workflow it means; an Agent token's is its
// own. A config that is not the one this start of the proxy asked for is
// refused.
func TestRuntimeCallsNeedAWorkflowForAPersonAndTheRunTheyAskedFor(t *testing.T) {
	served := `{"schemaVersion":1,"run":"` + testRun + `","configGeneration":1,"configEnv":{},"connections":[]}`
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(served))
	}))
	defer server.Close()
	ctx := context.Background()
	person, err := NewClient(server.URL, testToken("pss_user", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := person.FetchConfig(ctx, testEnvelope("")); err == nil || !strings.Contains(err.Error(), "workflowId is required") {
		t.Fatalf("a person's config without a Workflow: %v", err)
	}
	if _, err := person.Capabilities(ctx, testEnvelope("")); err == nil {
		t.Fatal("a person's capabilities were asked for without a Workflow")
	}
	if _, err := person.FetchConfig(ctx, RuntimeEnvelope{WorkflowID: "workflow-1"}); err == nil || !strings.Contains(err.Error(), "run label") {
		t.Fatalf("a config without a run label: %v", err)
	}
	if _, err := person.ShipEvents(ctx, RuntimeEnvelope{WorkflowID: "workflow-1"}, EventBatch{}); err == nil || !strings.Contains(err.Error(), "run label") {
		t.Fatalf("events without a run label: %v", err)
	}
	if calls != 0 {
		t.Fatalf("a refused call reached the Console %d times", calls)
	}
	agent, err := NewClient(server.URL, testToken("pss_agent", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.FetchConfig(ctx, testEnvelope("")); err != nil {
		t.Fatalf("an Agent token's config without a Workflow: %v", err)
	}
	served = strings.Replace(served, testRun, "run-of-another-start-0000", 1)
	if _, err := agent.FetchConfig(ctx, testEnvelope("")); err == nil || !strings.Contains(err.Error(), "another run") {
		t.Fatalf("a config for another run: %v", err)
	}
}

func TestRequestRoutesUseSharedSDKWithoutChangingForwardingContract(t *testing.T) {
	previousUserAgent := network.GetUserAgent()
	network.SetUserAgent("phase-cli/test sdk-request-adapter")
	t.Cleanup(func() { network.SetUserAgent(previousUserAgent) })

	var requestCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/requests/"):
			requestCalls.Add(1)
			if got := r.Header.Get("User-Agent"); got != "phase-cli/test sdk-request-adapter" {
				t.Errorf("User-Agent = %q", got)
			}
			if got := r.Header.Get("X-Use-Camel-Case"); got != "true" {
				t.Errorf("shared SDK marker = %q", got)
			}
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/requests/") {
				_, _ = w.Write([]byte(`{"schemaVersion":1,"requests":[{"schemaVersion":1,"id":"request-123","status":"pending","kind":"setup","credentialProvider":"aws","credentialName":"AWS - EC2, RDS, S3 full access","serviceType":"aws","markdown":"Set up AWS deployment access","approvalUrl":"https://console.phase.dev/phase/requests?request=request-123"}]}`))
				return
			}
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusCreated)
			}
			_, _ = w.Write([]byte(`{"schemaVersion":1,"id":"request-123","status":"approved","kind":"setup","credentialProvider":"aws","credentialName":"AWS - EC2, RDS, S3 full access","serviceType":"aws","credentialId":"credential-123","connectionId":"connection-123","grantId":"grant-123","markdown":"Set up AWS deployment access","approvalUrl":"https://console.phase.dev/phase/requests?request=request-123","runtimeAction":"restart_required"}`))
		default:
			t.Errorf("unexpected route %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	created, statusCode, err := client.CreateRequestWithStatus(context.Background(), "", CreateRequestRequest{
		Kind: "setup", CredentialProvider: "aws", CredentialName: "AWS - EC2, RDS, S3 full access", ServiceType: "aws", Markdown: "need AWS",
	})
	if err != nil || statusCode != http.StatusCreated {
		t.Fatalf("CreateRequestWithStatus = %+v, %d, %v", created, statusCode, err)
	}
	if created.Markdown != "Set up AWS deployment access" {
		t.Fatalf("created request lost markdown: %+v", created)
	}
	polled, err := client.PollRequest(context.Background(), "request-123")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := client.ListPendingRequests(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if requestCalls.Load() != 3 || polled.ApprovalURL == "" || polled.CredentialID != "credential-123" ||
		polled.ConnectionID != "connection-123" || polled.GrantID != "grant-123" ||
		polled.Markdown != "Set up AWS deployment access" || polled.RuntimeAction != RequestRuntimeActionRestartRequired {
		t.Fatalf("shared SDK response lost relay fields: %+v", polled)
	}
	if len(pending.Requests) != 1 || pending.Requests[0].Markdown != "Set up AWS deployment access" {
		t.Fatalf("shared SDK pending request lost markdown: %+v", pending)
	}
}

func TestSharedSDKRequestErrorIsBoundedAndMapped(t *testing.T) {
	secret := testToken("pss_agent", 1, "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "3")
		w.Header().Set("X-Request-ID", "request-id-123")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintf(w, `{"error":{"code":"busy","message":"retry %s","retryable":true,"details":{"raw":"live-secret"}}}`, secret)
	}))
	defer server.Close()

	client, err := NewClient(server.URL, secret, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, statusCode, err := client.CreateRequestWithStatus(context.Background(), "", CreateRequestRequest{
		Kind: "setup", ServiceType: "aws", CredentialProvider: "aws", CredentialName: "AWS production", Markdown: "need access",
	})
	var apiErr *Error
	if statusCode != http.StatusTooManyRequests || !errors.As(err, &apiErr) {
		t.Fatalf("error = %T %v, status=%d", err, err, statusCode)
	}
	if apiErr.Code != "busy" || !apiErr.Retryable || apiErr.RetryAfter != 3*time.Second || apiErr.RequestID != "request-id-123" {
		t.Fatalf("mapped error = %+v", apiErr)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "live-secret") {
		t.Fatalf("mapped SDK error leaked response details: %v", err)
	}
}

func TestClientNeverFollowsSameOrCrossOriginRedirects(t *testing.T) {
	for _, crossOrigin := range []bool{false, true} {
		name := "same-origin"
		if crossOrigin {
			name = "cross-origin"
		}
		t.Run(name, func(t *testing.T) {
			var targetCalls atomic.Int32
			var leakedAuthorization atomic.Value
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetCalls.Add(1)
				leakedAuthorization.Store(r.Header.Get("Authorization"))
				_, _ = w.Write([]byte(`{}`))
			}))
			defer target.Close()
			var source *httptest.Server
			source = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/redirect-target") {
					targetCalls.Add(1)
					leakedAuthorization.Store(r.Header.Get("Authorization"))
					_, _ = w.Write([]byte(`{}`))
					return
				}
				location := source.URL + "/redirect-target"
				if crossOrigin {
					location = target.URL
				}
				http.Redirect(w, r, location, http.StatusTemporaryRedirect)
			}))
			defer source.Close()

			originalRedirect := func(*http.Request, []*http.Request) error { return nil }
			supplied := &http.Client{Transport: source.Client().Transport, CheckRedirect: originalRedirect}
			client, err := NewClient(source.URL, testToken("pss_agent", 1, ""), supplied)
			if err != nil {
				t.Fatal(err)
			}
			if client.httpClient == supplied || supplied.CheckRedirect == nil {
				t.Fatal("NewClient mutated or reused the supplied http.Client")
			}
			_, err = client.Context(context.Background(), testEnvelope(""), "")
			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect {
				t.Fatalf("redirect response = %T %v", err, err)
			}
			if targetCalls.Load() != 0 {
				t.Fatalf("redirect target was followed and received %q", leakedAuthorization.Load())
			}
		})
	}
}

func TestAgentAPIBasePathNormalization(t *testing.T) {
	for _, host := range []string{"https://console.phase.dev", "https://console.phase.dev/"} {
		client, err := NewClient(host, testToken("pss_agent", 1, ""), http.DefaultClient)
		if err != nil {
			t.Fatalf("NewClient(%q): %v", host, err)
		}
		endpoint, err := url.Parse(client.endpoint("runtime", "config"))
		if err != nil {
			t.Fatal(err)
		}
		if endpoint.Path != "/service/public/v1/agents/runtime/config/" || client.Host() != "https://console.phase.dev" {
			t.Fatalf("host %q: path %q, client host %q", host, endpoint.Path, client.Host())
		}
	}
	for _, invalid := range []string{
		"https://user:pass@example.test",
		"https://example.test?tenant=one",
		"https://example.test#fragment",
		"https://example.test/phase",
		"https://example.test/service/public",
		"https://example.test/service/public/v1/agents",
	} {
		if _, err := NewClient(invalid, testToken("pss_agent", 1, ""), http.DefaultClient); err == nil {
			t.Fatalf("expected host rejection for %q", invalid)
		}
	}
}

func TestAgentAPIRequiresHTTPSOutsideExplicitLoopback(t *testing.T) {
	tests := []struct {
		host    string
		allowed bool
	}{
		{"http://127.0.0.1:8080", true},
		{"http://[::1]:8080", true},
		{"http://localhost:8080", true},
		{"http://LOCALHOST.:8080", true},
		{"https://console.phase.dev", true},
		{"https://10.0.0.1", true},
		{"http://console.phase.dev", false},
		{"http://10.0.0.1", false},
		{"http://localhost.example.com", false},
	}
	for _, test := range tests {
		t.Run(test.host, func(t *testing.T) {
			_, err := NewClient(test.host, testToken("pss_agent", 1, ""), http.DefaultClient)
			if (err == nil) != test.allowed {
				t.Fatalf("NewClient(%q) error=%v, allowed=%t", test.host, err, test.allowed)
			}
		})
	}
}

func TestFetchConfigParsesConsoleGoldenContractAndRedacts(t *testing.T) {
	golden, err := os.ReadFile("testdata/runtime_config_response.json")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/service/public/v1/agents/runtime/config/" {
			t.Errorf("request = %s %q", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer User "+strings.Repeat("a", 64) {
			t.Errorf("authorization = %q", got)
		}
		var request RuntimeEnvelope
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if request.WorkflowID != "workflow-123" || request.SchemaVersion != 1 || request.Run != testRun {
			t.Errorf("unexpected request: %+v", request)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(golden)
	}))
	defer server.Close()

	client, err := NewClient(server.URL, testToken("pss_user", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.FetchConfig(context.Background(), testEnvelope("workflow-123"))
	if err != nil {
		t.Fatal(err)
	}
	if response.Run != testRun || response.ConfigGeneration != 1 {
		t.Fatalf("unexpected response: %s", response)
	}
	if response.LeakProtection == nil || !response.LeakProtection.CredentialFormats {
		t.Fatalf("the Agent's leak protection settings were dropped: %+v", response.LeakProtection)
	}
	if response.ConfigEnv["AWS_DEFAULT_REGION"] != "us-east-1" || response.Connections[0].ConfigEnv["AWS_DEFAULT_REGION"] != "us-east-1" ||
		response.Connections[0].ConnectionName != "Production AWS" ||
		len(response.Connections[0].EnvironmentBindings) != 15 {
		t.Fatalf("config environment contract was dropped: config=%v bindings=%v", response.ConfigEnv, response.Connections[0].EnvironmentBindings)
	}
	if response.Connections[0].CredentialProvider != "aws" || response.Connections[0].CredentialName != "AWS - EC2, RDS, S3 full access" ||
		response.Connections[0].CredentialRevision != "credential-revision-1" {
		t.Fatalf("config credential metadata was dropped: %+v", response.Connections[0])
	}
	if _, ok := response.Connections[0].AgentEnv.Get("AWS_IAM_USERNAME"); ok {
		t.Fatal("config fixture retained a generated Dynamic Secret identity")
	}
	if token, ok := response.Connections[0].AgentEnv.Get("AWS_SESSION_TOKEN"); !ok || token != "phx_aws_session_REDACTED_DECOY" {
		t.Fatalf("config fixture did not install the proxy-only AWS session token: %q, %t", token, ok)
	}
	if token, ok := LookupMaterial(response.Connections[0].DecoyMaterial, "session_token"); !ok || token != "phx_aws_session_REDACTED_DECOY" {
		t.Fatalf("config fixture did not retain AWS session-token decoy material: %q, %t", token, ok)
	}
	secret, ok := response.Connections[0].SecretMaterial.Get("secretAccessKey")
	if !ok || secret != "REDACTED_PROXY_ONLY" {
		t.Fatal("proxy-only secret material was not decoded")
	}
	secret, ok = response.Connections[0].SecretMaterial.Get("secret_access_key")
	if !ok || secret != "REDACTED_PROXY_ONLY" {
		t.Fatal("snake_case valueFrom did not resolve CamelCase Console material")
	}
	liveAccessKey, liveOK := response.Connections[0].SecretMaterial.Get("access_key_id")
	agentAccessKey, agentOK := response.Connections[0].AgentEnv.Get("AWS_ACCESS_KEY_ID")
	if !liveOK || !agentOK || liveAccessKey == "" || agentAccessKey == "" || liveAccessKey == agentAccessKey {
		t.Fatal("AWS live and Agent-visible access-key IDs were not separated")
	}
	formatted := fmt.Sprintf("%v %+v %#v %#v", response, response, response, response.Connections[0].SecretMaterial)
	for _, secretValue := range []string{"REDACTED_PROXY_ONLY", "AKIALIVEEXAMPLE00000", "PHX_REDACTED_DECOY"} {
		if strings.Contains(formatted, secretValue) {
			t.Fatalf("formatted response leaked %q: %s", secretValue, formatted)
		}
	}
}

func TestLookupMaterialRejectsSemanticCollisions(t *testing.T) {
	values := map[string]string{
		"accessKeyId":   "first",
		"access_key_id": "second",
	}
	for _, name := range []string{"accessKeyId", "access_key_id", "ACCESS_KEY_ID"} {
		if value, ok := LookupMaterial(values, name); ok || value != "" {
			t.Fatalf("ambiguous %q resolved to %q", name, value)
		}
	}
	if value, ok := LookupMaterial(map[string]string{"accessKeyId": "only"}, "access_key_id"); !ok || value != "only" {
		t.Fatalf("unambiguous semantic lookup=(%q,%t)", value, ok)
	}
	if value, ok := LookupMaterial(map[string]string{"opaque-key": "exact"}, "opaque-key"); !ok || value != "exact" {
		t.Fatalf("exact opaque lookup=(%q,%t)", value, ok)
	}
}

// Discover has no Console call behind it: the proxy answers from the config
// it holds. What it shows of a Connection is everything but the live value
// and the provider's rules, which is the golden file here.
func TestDiscoverIsTheHeldConfigWithoutSecretMaterial(t *testing.T) {
	held, err := os.ReadFile("testdata/runtime_config_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var config RuntimeConfig
	if err := json.Unmarshal(held, &config); err != nil {
		t.Fatal(err)
	}
	response := DiscoverResponse{SchemaVersion: config.SchemaVersion, ConfigGeneration: config.ConfigGeneration, ConfigEnv: config.ConfigEnv}
	for _, connection := range config.Connections {
		discovered, err := connection.Discover()
		if err != nil {
			t.Fatal(err)
		}
		response.Connections = append(response.Connections, discovered)
	}
	if len(response.Connections) != 1 {
		t.Fatalf("unexpected discover response: %+v", response)
	}
	connection := response.Connections[0]
	if response.ConfigEnv["AWS_DEFAULT_REGION"] != "us-east-1" || connection.ConfigEnv["AWS_DEFAULT_REGION"] != "us-east-1" ||
		connection.ConnectionName != "Production AWS" || len(connection.EnvironmentBindings) != 15 {
		t.Fatalf("discover environment contract was dropped: config=%v connection=%+v", response.ConfigEnv, connection)
	}
	if connection.CredentialID != "credential-aws" || connection.CredentialProvider != "aws" || connection.CredentialName != "AWS - EC2, RDS, S3 full access" {
		t.Fatalf("discover credential metadata was dropped: %+v", connection)
	}
	if connection.AgentEnv["AWS_SESSION_TOKEN"] != "phx_aws_session_REDACTED_DECOY" ||
		connection.DecoyMaterial["sessionToken"] != "phx_aws_session_REDACTED_DECOY" {
		t.Fatalf("discover dropped AWS session-token decoy state: %+v", connection)
	}
	if connection.Injection.Action != "aws_sigv4" || connection.ConnectionConfig["region"] != "us-east-1" {
		t.Fatalf("discover execution metadata was dropped: %+v", connection)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	for _, withheld := range []string{"secretMaterial", "sealedMaterial", "agentKey", "secretGuard", "credentialEnvironment", "REDACTED_PROXY_ONLY", "AKIALIVEEXAMPLE00000"} {
		if strings.Contains(string(encoded), withheld) {
			t.Fatalf("discover shows %s: %s", withheld, encoded)
		}
	}
	golden, err := os.ReadFile("testdata/discover_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(golden, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discover built from the held config differs from the golden file\nbuilt:  %s\ngolden: %s", encoded, golden)
	}
}

// A Connection's policy and its grant's time limit are shown as the Console
// sent them, and a sealed value never is.
func TestDiscoverShowsThePolicyAsSentAndNeverASealedValue(t *testing.T) {
	var connection Connection
	payload := `{"grantId":"grant-1","connectionId":"connection-1","serviceType":"http","protocol":"http","policy":` + policyPayload +
		`,"grantExpiresAt":"2026-11-15T10:00:00Z","sealedMaterial":{"version":1,"keyVersion":2,"publicKey":"aabb","ciphertext":"ph:v1:aa:bb","wrappedKey":"ph:v1:cc:dd"},"secretMaterial":{"token":"live-value-0123456789"}}`
	if err := json.Unmarshal([]byte(payload), &connection); err != nil {
		t.Fatal(err)
	}
	discovered, err := connection.Discover()
	if err != nil {
		t.Fatal(err)
	}
	shown, err := json.Marshal(discovered)
	if err != nil || !strings.Contains(string(shown), `"policy":`+policyPayload) || !strings.Contains(string(shown), `"grantExpiresAt":"2026-11-15T10:00:00Z"`) {
		t.Fatalf("shown = %s err=%v", shown, err)
	}
	for _, withheld := range []string{"live-value-0123456789", "ph:v1:", "sealedMaterial", "secretMaterial"} {
		if strings.Contains(string(shown), withheld) {
			t.Fatalf("discover shows %s: %s", withheld, shown)
		}
	}
}

func TestAgentRuntimeSurfaceDoesNotExposeDynamicLeaseContract(t *testing.T) {
	if _, exists := reflect.TypeOf(Connection{}).FieldByName("Lease"); exists {
		t.Fatal("Connection must not expose an Agent-owned lease")
	}
	if _, exists := reflect.TypeOf((*Client)(nil)).MethodByName("RenewLease"); exists {
		t.Fatal("Client must not expose the removed Agent lease renewal endpoint")
	}

	fixture, err := os.ReadFile(filepath.Join("testdata", "runtime_config_response.json"))
	if err != nil {
		t.Fatalf("read config fixture: %v", err)
	}
	if bytes.Contains(fixture, []byte(`"lease"`)) {
		t.Fatal("config fixture must not grant Agent-owned provider lease management")
	}
}

func TestEnvironmentBindingWireIsValueFreeAndStrict(t *testing.T) {
	var binding EnvironmentBinding
	if err := json.Unmarshal([]byte(`{"name":"AWS_PROFILE","action":"unset","source":"runtime","sourceField":"secret_access_key","sensitive":false,"systemManaged":true}`), &binding); err != nil {
		t.Fatal(err)
	}
	if err := binding.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{
		`{"name":"AWS_PROFILE","action":"unset","source":"runtime","value":"forbidden","sensitive":false,"systemManaged":true}`,
		`{"name":"SAFE","action":"set","source":"future","sourceField":"value","sensitive":false,"systemManaged":true}`,
		`{"name":"aws_profile","action":"unset","source":"runtime","sourceField":"secret_access_key","sensitive":false,"systemManaged":true}`,
		`{"name":"AWS_PROFILE","action":"unset","source":"runtime","sensitive":false,"systemManaged":true}`,
	} {
		var candidate EnvironmentBinding
		if err := json.Unmarshal([]byte(payload), &candidate); err == nil {
			if validateErr := candidate.Validate(); validateErr == nil {
				t.Fatalf("unsafe environment binding was accepted: %s", payload)
			}
		}
	}
}

// A binding newer than this client (a member, an action or a source it does
// not know) is never applied, and costs only its own Connection.
func TestNewerEnvironmentBindingMakesOnlyItsConnectionUnavailable(t *testing.T) {
	current := `{"name":"EXAMPLE_API_KEY","action":"set","source":"decoy","sourceField":"token","sensitive":true,"systemManaged":false}`
	for name, newer := range map[string]string{
		"an unknown member":       `{"name":"EXAMPLE_API_KEY","action":"set","source":"decoy","sourceField":"token","sensitive":true,"systemManaged":false,"format":"file"}`,
		"a value beside the name": `{"name":"EXAMPLE_API_KEY","action":"set","source":"decoy","sourceField":"token","sensitive":true,"systemManaged":false,"value":"x"}`,
		"an unknown source":       `{"name":"EXAMPLE_API_KEY","action":"set","source":"secret_reference","sourceField":"token","sensitive":true,"systemManaged":false}`,
		"an unknown action":       `{"name":"EXAMPLE_API_KEY","action":"append","source":"decoy","sourceField":"token","sensitive":true,"systemManaged":false}`,
	} {
		payload := `{"schemaVersion":1,"run":"run-0123456789abcdef","configGeneration":1,"configEnv":{},"connections":[` +
			`{"connectionId":"newer","serviceType":"http","protocol":"http","environmentBindings":[` + current + `,` + newer + `]},` +
			`{"connectionId":"current","serviceType":"http","protocol":"http","environmentBindings":[` + current + `]}]}`
		var config RuntimeConfig
		if err := json.Unmarshal([]byte(payload), &config); err != nil {
			t.Fatalf("%s: the config payload was refused outright: %v", name, err)
		}
		binding := config.Connections[0].EnvironmentBindings[1]
		if !binding.Unsupported() || binding.Validate() == nil || config.Connections[0].EnvironmentBindings[0].Unsupported() {
			t.Errorf("%s: binding = %+v", name, binding)
		}
		if failure := config.Connections[0].AccessPolicyFailure(); failure != EnvironmentBindingsUnsupported {
			t.Errorf("%s: failure = %q", name, failure)
		}
		if failure := config.Connections[1].AccessPolicyFailure(); failure != "" {
			t.Errorf("%s: the other Connection is unavailable: %q", name, failure)
		}
	}
}

// A whenAbsent newer than this client, in an injection list or the single
// injection, costs only its own Connection.
func TestNewerWhenAbsentMakesOnlyItsConnectionUnavailable(t *testing.T) {
	injection := func(whenAbsent string) string {
		return `{"action":"set_header","name":"Authorization","valueFormat":"Bearer {value}","valueFrom":{"source":"credential","field":"token"},"whenAbsent":"` + whenAbsent + `"}`
	}
	payload := `{"schemaVersion":1,"run":"run-0123456789abcdef","configGeneration":1,"configEnv":{},"connections":[` +
		`{"connectionId":"listed","serviceType":"http","protocol":"http","injections":[` + injection("attach") + `,` + injection("retry") + `]},` +
		`{"connectionId":"single","serviceType":"github","protocol":"http","injection":` + injection("defer") + `},` +
		`{"connectionId":"current","serviceType":"http","protocol":"http","injections":[` + injection("attach") + `,` + injection("block") + `,` + injection("") + `]}]}`
	var config RuntimeConfig
	if err := json.Unmarshal([]byte(payload), &config); err != nil {
		t.Fatalf("the config payload was refused outright: %v", err)
	}
	for index, want := range []string{WhenAbsentUnsupported, WhenAbsentUnsupported, ""} {
		if failure := config.Connections[index].AccessPolicyFailure(); failure != want {
			t.Errorf("%s: failure = %q, want %q", config.Connections[index].ConnectionID, failure, want)
		}
	}
}

func TestResolvedEnvironmentBindingProvenanceIsFailClosed(t *testing.T) {
	bindings := []EnvironmentBinding{
		{Name: "AWS_ACCESS_KEY_ID", Action: EnvironmentBindingSet, Source: EnvironmentSourceIdentifier, SourceField: "access_key_id", SystemManaged: true},
		{Name: "AWS_SECRET_ACCESS_KEY", Action: EnvironmentBindingSet, Source: EnvironmentSourceDecoy, SourceField: "secret_access_key", Sensitive: true, SystemManaged: true},
		{Name: "AWS_REGION", Action: EnvironmentBindingSet, Source: EnvironmentSourceConnectionConfig, SourceField: "region", SystemManaged: true},
		{Name: "AWS_PROFILE", Action: EnvironmentBindingUnset, Source: EnvironmentSourceRuntime, SourceField: "secret_access_key", SystemManaged: true},
	}
	identifiers := map[string]string{"accessKeyId": "identifier"}
	decoys := map[string]string{"secretAccessKey": "decoy"}
	connectionConfig := map[string]any{"region": "us-east-1"}
	agentEnv := map[string]string{"AWS_ACCESS_KEY_ID": "identifier", "AWS_SECRET_ACCESS_KEY": "decoy"}
	configEnv := map[string]string{"AWS_REGION": "us-east-1"}
	if err := ValidateResolvedEnvironmentBindings(bindings, identifiers, decoys, connectionConfig, agentEnv, configEnv); err != nil {
		t.Fatal(err)
	}

	wrongPlane := append([]EnvironmentBinding(nil), bindings...)
	wrongPlane[0].Source = EnvironmentSourceConnectionConfig
	wrongPlane[0].SourceField = "region"
	if err := ValidateResolvedEnvironmentBindings(wrongPlane, identifiers, decoys, connectionConfig, agentEnv, configEnv); err == nil {
		t.Fatal("cross-plane environment provenance was accepted")
	}
	localOnly := append([]EnvironmentBinding(nil), bindings...)
	localOnly[0].Source = EnvironmentSourceProxy
	localOnly[0].SourceField = ""
	if err := ValidateResolvedEnvironmentBindings(localOnly, identifiers, decoys, connectionConfig, agentEnv, configEnv); err == nil {
		t.Fatal("CLI-local source was accepted from a provider response")
	}
	if err := ValidateResolvedEnvironmentBindings(bindings, identifiers, map[string]string{}, connectionConfig, agentEnv, configEnv); err == nil {
		t.Fatal("missing decoy provenance was accepted")
	}
}

func TestRequestResponseCarriesCredentialContextAndRequestExpiry(t *testing.T) {
	var response RequestResponse
	payload := []byte(`{"schemaVersion":1,"id":"request-1","status":"approved","kind":"setup","credentialProvider":"aws","credentialName":"AWS - EC2, RDS, S3 full access","serviceType":"aws","credentialId":"credential-1","connectionId":"connection-1","grantId":"grant-1","markdown":"Set up AWS deployment access","runtimeAction":"restart_required","cooldown":true,"resolutionNote":"go ahead","requestExpiresAt":"2026-07-20T00:00:00Z"}`)
	if err := json.Unmarshal(payload, &response); err != nil {
		t.Fatal(err)
	}
	if response.RequestExpiresAt == nil ||
		response.SchemaVersion != SchemaVersion || response.Kind != "setup" || response.CredentialProvider != "aws" ||
		response.CredentialName != "AWS - EC2, RDS, S3 full access" ||
		response.ServiceType != "aws" || response.CredentialID != "credential-1" || response.ConnectionID != "connection-1" ||
		response.GrantID != "grant-1" || response.Markdown != "Set up AWS deployment access" || response.RuntimeAction != RequestRuntimeActionRestartRequired || !response.Cooldown {
		t.Fatalf("request credential context was lost: %+v", response)
	}
}

func TestCreateRequestRequestEncodesOnlyTheSelectedShape(t *testing.T) {
	tests := []struct {
		name      string
		request   CreateRequestRequest
		want      []string
		doNotWant []string
	}{
		{
			name: "setup",
			request: CreateRequestRequest{
				Kind: "setup", CredentialProvider: "github", CredentialName: "GitHub production", ServiceType: "github", Markdown: "need a key",
			},
			want:      []string{`"kind":"setup"`, `"credentialProvider":"github"`, `"credentialName":"GitHub production"`, `"serviceType":"github"`, `"markdown":"need a key"`},
			doNotWant: []string{`"connectionId"`, `"dedupKey"`},
		},
		{
			name: "credential update",
			request: CreateRequestRequest{
				Kind: "credential_update", ConnectionID: "connection-1", CredentialID: "credential-1",
				CredentialProvider: "aws", CredentialName: "AWS production", Markdown: "expand permissions",
			},
			want:      []string{`"kind":"credential_update"`, `"connectionId":"connection-1"`, `"credentialId":"credential-1"`, `"credentialProvider":"aws"`, `"credentialName":"AWS production"`},
			doNotWant: []string{`"serviceType"`},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := json.Marshal(test.request)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range test.want {
				if !bytes.Contains(encoded, []byte(want)) {
					t.Fatalf("encoded request %s does not contain %s", encoded, want)
				}
			}
			for _, unwanted := range test.doNotWant {
				if bytes.Contains(encoded, []byte(unwanted)) {
					t.Fatalf("encoded request %s unexpectedly contains %s", encoded, unwanted)
				}
			}
		})
	}
}

func TestAgentIdentityUsesAgentOnlyEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/service/public/v1/agents/identity/" {
			t.Errorf("unexpected identity request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer Agent "+strings.Repeat("a", 64) {
			t.Errorf("authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schemaVersion":1,
			"principalType":"agent",
			"agent":{"id":"agent-123","name":"Claude"},
			"workflow":{"id":"workflow-123","name":"Default"},
			"organization":{"id":"org-123","name":"Phase"}
		}`))
	}))
	defer server.Close()

	client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	identity, err := client.Identity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if identity.Agent.Name != "Claude" || identity.Workflow.Name != "Default" || identity.Organization.Name != "Phase" {
		t.Fatalf("unexpected Agent identity: %+v", identity)
	}
}

func TestAgentIdentityRejectsNonAgentTokensAndIncompleteResponses(t *testing.T) {
	userClient, err := NewClient("https://console.phase.dev", testToken("pss_user", 1, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := userClient.Identity(context.Background()); err == nil {
		t.Fatal("expected User token identity lookup to fail locally")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"schemaVersion":1,"principalType":"agent","agent":{"id":"agent-123","name":"Claude"}}`))
	}))
	defer server.Close()
	agentClient, err := NewClient(server.URL, testToken("pss_agent", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentClient.Identity(context.Background()); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected incomplete identity rejection, got %v", err)
	}
}

func TestAPIErrorDropsDetailsAndRedactsCredentialShapedMessage(t *testing.T) {
	secret := testToken("pss_agent", 1, "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `{"error":{"code":"denied","message":"bad %s","retryable":false,"details":{"raw":"live-secret"}}}`, secret)
	}))
	defer server.Close()
	client, err := NewClient(server.URL, secret, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Identity(context.Background())
	if err == nil {
		t.Fatal("expected validation failure")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "live-secret") {
		t.Fatalf("error leaked credential material: %v", err)
	}
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != "denied" {
		t.Fatalf("expected typed API error, got %T %v", err, err)
	}
}

func TestAPIErrorCarriesRetryMetadata(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "canonical envelope", body: `{"error":{"code":"busy","message":"retry later","retryable":true}}`},
		{name: "malformed envelope", body: `not-json`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-Request-ID", "request-id-123")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()

			client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), server.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Identity(context.Background())
			var apiErr *Error
			if !errors.As(err, &apiErr) {
				t.Fatalf("error = %T %v, want *Error", err, err)
			}
			if apiErr.StatusCode != http.StatusTooManyRequests || apiErr.RetryAfter != 7*time.Second || apiErr.RequestID != "request-id-123" {
				t.Fatalf("retry metadata = %+v", apiErr)
			}
		})
	}
}

// A Console with no Agent API answers its routes with a 404 that is not its
// error envelope: a page, the web framework's own body, or nothing.
func TestA404WithoutAnErrorCodeSaysToUpgradeTheConsole(t *testing.T) {
	for _, body := range []string{"<h1>Not Found</h1>", `{"detail":"Not found."}`, ""} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(body))
		}))
		client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), server.Client())
		if err != nil {
			t.Fatal(err)
		}
		_, identityErr := client.Identity(context.Background())
		_, accessErr := client.AppAccess(context.Background())
		_, requestErr := client.PollRequest(context.Background(), "request-123")
		server.Close()
		for route, err := range map[string]error{"identity": identityErr, "app-access": accessErr, "requests": requestErr} {
			if !errors.Is(err, ErrConsoleWithoutAgents) || err.Error() != "This Phase Console doesn't support Phase AI Agents yet. Upgrade the Console to use this feature." {
				t.Fatalf("%s, a 404 of %q: %v", route, body, err)
			}
		}
	}
}

// A 404 that is the Console's own error keeps the Console's message.
func TestA404WithAnErrorCodeKeepsTheConsolesMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		if strings.HasSuffix(r.URL.Path, "/app-access/") {
			_, _ = w.Write([]byte(`{"error":"No app with that id exists.","code":"environment_not_found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"error":{"code":"workflow_not_found","message":"The Agent Workflow was not found.","retryable":false,"details":{}}}`))
	}))
	defer server.Close()
	client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, identityErr := client.Identity(context.Background())
	_, requestErr := client.PollRequest(context.Background(), "request-123")
	for route, err := range map[string]error{"identity": identityErr, "requests": requestErr} {
		var apiErr *Error
		if errors.Is(err, ErrConsoleWithoutAgents) || !errors.As(err, &apiErr) || apiErr.Code != "workflow_not_found" || apiErr.Message != "The Agent Workflow was not found." {
			t.Fatalf("%s: %v", route, err)
		}
	}
	_, err = client.AppAccess(context.Background())
	var refusal *AppSecretsError
	if errors.Is(err, ErrConsoleWithoutAgents) || !errors.As(err, &refusal) || refusal.Code != "environment_not_found" || refusal.Message != "No app with that id exists." {
		t.Fatalf("app-access: %v", err)
	}
}

// The Console refuses a whole batch of events for the ones it will never take,
// and says which they are. Only their positions are kept from the details.
func TestAPIErrorKeepsThePositionsOfTheEventsARefusalNames(t *testing.T) {
	for _, test := range []struct {
		name, details string
		want          []int
	}{
		{name: "several events", details: `{"eventIndexes":[0,3]}`, want: []int{0, 3}},
		{name: "one malformed event", details: `{"eventIndex":2,"field":"host"}`, want: []int{2}},
		{name: "both members", details: `{"eventIndexes":[1],"eventIndex":4}`, want: []int{1, 4}},
		{name: "no positions", details: `{"field":"batchId"}`},
		{name: "empty details", details: `{}`},
		{name: "details that are not an object", details: `"eventIndexes"`},
		{name: "positions that are not numbers", details: `{"eventIndexes":["0"]}`},
		{name: "a position that is not whole", details: `{"eventIndexes":[0.5]}`},
		{name: "a position before the batch", details: `{"eventIndexes":[0,-1]}`},
		{name: "one position before the batch", details: `{"eventIndex":-1}`},
		{name: "a position that is null", details: `{"eventIndexes":[null]}`},
		{name: "a null among positions", details: `{"eventIndexes":[2,null]}`},
		{name: "one position that is null", details: `{"eventIndex":null}`},
		{name: "positions that are null", details: `{"eventIndexes":null}`},
		{name: "more positions than a batch holds", details: `{"eventIndexes":[` + strings.Repeat("0,", maxRefusedEventIndexes) + `0]}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := `{"error":{"code":"agent_event_grant_not_found","message":"refused","retryable":false,"details":` + test.details + `}}`
			var apiErr *Error
			if err := decodeAPIError(http.StatusNotFound, []byte(body), http.Header{}); !errors.As(err, &apiErr) {
				t.Fatalf("error = %T %v, want *Error", err, err)
			}
			if apiErr.Code != "agent_event_grant_not_found" || !reflect.DeepEqual(apiErr.EventIndexes, test.want) {
				t.Fatalf("error = %+v, want the positions %v", apiErr, test.want)
			}
		})
	}
	// An answer with no details, or that is not the Console's envelope, names none.
	for _, body := range []string{`{"error":{"code":"busy","message":"retry later","retryable":true}}`, `not-json`} {
		var apiErr *Error
		if err := decodeAPIError(http.StatusBadRequest, []byte(body), http.Header{}); !errors.As(err, &apiErr) || apiErr.EventIndexes != nil {
			t.Fatalf("error for %q = %+v, want no positions", body, err)
		}
	}
}

func TestConnectionAgentEnvironmentRedactsItsDecoys(t *testing.T) {
	const decoy = "phx_decoy_sensitive_value_123456789"
	var connection Connection
	if err := json.Unmarshal([]byte(`{"agentEnv":{"PGUSER":"agent","PGPASSWORD":"`+decoy+`"},"secretMaterial":{}}`), &connection); err != nil {
		t.Fatal(err)
	}
	if value, ok := connection.AgentEnv.Get("PGPASSWORD"); !ok || value != decoy {
		t.Fatal("explicit AgentEnvironment access failed")
	}
	formatted := fmt.Sprintf("%+v %#v", connection, connection)
	encoded, err := json.Marshal(connection)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(formatted, decoy) || bytes.Contains(encoded, []byte(decoy)) {
		t.Fatalf("Agent environment leaked a decoy: %s %s", formatted, encoded)
	}
}

// A 401 that names the DPoP scheme is about this request's device proof, not
// the token: it is marked, and it keeps the Console's sentence, which says
// what to do. Any other 401 is left exactly as it was.
func TestAPIErrorMarksARefusedDeviceProof(t *testing.T) {
	const sentence = `This token is pinned to the device "Office Mac" and only works with the Phase CLI on that device. Run "phase auth" on this machine to log in again.`
	body := []byte(`{"detail":` + strconv.Quote(sentence) + `,"error":` + strconv.Quote(sentence) + `}`)

	for name, challenge := range map[string]string{
		"as the Console sends it": `DPoP error="invalid_dpop_proof"`,
		"another case":            `dpop error="invalid_dpop_proof"`,
		"the scheme alone":        `DPoP`,
	} {
		headers := http.Header{}
		headers.Set("WWW-Authenticate", challenge)
		var apiErr *Error
		if err := decodeAPIError(http.StatusUnauthorized, body, headers); !errors.As(err, &apiErr) {
			t.Fatalf("%s: not an API error: %v", name, err)
		}
		if !apiErr.DeviceProofRejected || apiErr.StatusCode != http.StatusUnauthorized || apiErr.Message != sentence {
			t.Errorf("%s: got %+v", name, apiErr)
		}
	}

	for name, test := range map[string]struct {
		status    int
		challenge string
	}{
		"a token that is gone":            {http.StatusUnauthorized, "Bearer"},
		"no challenge":                    {http.StatusUnauthorized, ""},
		"a scheme that only starts so":    {http.StatusUnauthorized, "DPoPish x"},
		"the scheme under another status": {http.StatusForbidden, `DPoP error="invalid_dpop_proof"`},
	} {
		headers := http.Header{}
		if test.challenge != "" {
			headers.Set("WWW-Authenticate", test.challenge)
		}
		var apiErr *Error
		if err := decodeAPIError(test.status, body, headers); !errors.As(err, &apiErr) {
			t.Fatalf("%s: not an API error: %v", name, err)
		}
		if apiErr.DeviceProofRejected {
			t.Errorf("%s: marked as a refused device proof", name)
		}
		if strings.Contains(apiErr.Message, "pinned") {
			t.Errorf("%s: kept the body's text: %q", name, apiErr.Message)
		}
	}

	// The Agent endpoints and the secrets endpoints word the same refusal in
	// their own shapes, and the sentence is read from each.
	challenged := http.Header{}
	challenged.Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
	for name, shaped := range map[string]string{
		"the Agent error envelope": `{"error":{"code":"device_proof_rejected","message":` + strconv.Quote(sentence) + `,"retryable":false,"details":{}}}`,
		"the secrets endpoints":    `{"error":` + strconv.Quote(sentence) + `,"code":"device_proof_rejected"}`,
	} {
		var apiErr *Error
		if err := decodeAPIError(http.StatusUnauthorized, []byte(shaped), challenged); !errors.As(err, &apiErr) {
			t.Fatalf("%s: not an API error: %v", name, err)
		}
		if !apiErr.DeviceProofRejected || apiErr.Message != sentence {
			t.Errorf("%s: got %+v", name, apiErr)
		}
	}

	// A refusal with no readable sentence still says what to do.
	headers := http.Header{}
	headers.Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
	var apiErr *Error
	if err := decodeAPIError(http.StatusUnauthorized, []byte("not json"), headers); !errors.As(err, &apiErr) {
		t.Fatalf("not an API error: %v", err)
	}
	if !apiErr.DeviceProofRejected || !strings.Contains(apiErr.Message, "phase auth") {
		t.Errorf("got %+v", apiErr)
	}
}
