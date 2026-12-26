package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/devicekey"
)

type recordedCall struct {
	method, path, query, authorization, body string
}

func appSecretsServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *[]recordedCall) {
	t.Helper()
	var calls []recordedCall
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, recordedCall{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), string(body)})
		w.Header().Set("Content-Type", "application/json")
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

func TestAppSecretNeverFormatsItsValue(t *testing.T) {
	secret := AppSecret{ID: "s1", Key: "API_KEY", Value: "live-value"}
	if printed := fmt.Sprintf("%v %+v %#v %s", secret, secret, secret, secret); strings.Contains(printed, "live-value") {
		t.Fatalf("a secret formatted its value: %s", printed)
	}
}

func TestAppAccessRefusesOtherTokensAndUnknownSchemas(t *testing.T) {
	server, calls := appSecretsServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"schemaVersion":2,"apps":[],"expired":[]}`))
	})
	user, err := NewClient(server.URL, testToken("pss_user", 1, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := user.AppAccess(context.Background()); err == nil || len(*calls) != 0 {
		t.Fatalf("a personal token listed app access: %v calls=%d", err, len(*calls))
	}
	agent, err := NewClient(server.URL, testToken("pss_agent", 1, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.AppAccess(context.Background()); err == nil {
		t.Fatal("an unknown schema version was accepted")
	}
}

func TestAppSecretsErrorsKeepTheSentenceAndRequestOnly(t *testing.T) {
	const liveValue = "live-secret-value-sentinel"
	tests := []struct {
		name, body          string
		status              int
		retryAfter          string
		code, message       string
		request             string
		connectionName, cls string
		wantRetry           time.Duration
	}{
		{
			name: "grant missing", status: 403,
			body: `{"error":"No access to orders in Production.","code":"agent_grant_missing","request":{"kind":"setup","action":{"type":"agent_connection.app_access","version":1,"appId":"a","environments":["Production"],"access":"read"}},"value":"` + liveValue + `"}`,
			code: "agent_grant_missing", message: "No access to orders in Production.",
			request: `{"kind":"setup","action":{"type":"agent_connection.app_access","version":1,"appId":"a","environments":["Production"],"access":"read"}}`,
		},
		{
			name: "blocked", status: 403,
			body: `{"error":"Deleting is blocked.","code":"agent_access_blocked","connectionName":"orders secrets","class":"delete"}`,
			code: "agent_access_blocked", message: "Deleting is blocked.", connectionName: "orders secrets", cls: "delete",
		},
		{
			name: "invalid token in the Agent envelope", status: 401,
			body: `{"error":{"code":"invalid_token","message":"The Agent token is not valid.","retryable":false}}`,
			code: "invalid_token", message: "The Agent token is not valid.",
		},
		{
			name: "throttled", status: 429, retryAfter: "7",
			body:    `{"detail":"Request was throttled."}`,
			message: "Request was throttled.", wantRetry: 7 * time.Second,
		},
		{
			name: "not JSON", status: 502,
			body: `<html>` + liveValue + `</html>`, message: "Bad Gateway",
		},
		{
			name: "credential-shaped text", status: 403,
			body: `{"error":"Bad token pss_agent:v1:` + strings.Repeat("a", 64) + `:x","code":"agent_grant_missing","request":{"kind":"setup","title":"pss_user:v1:abc"}}`,
			code: "agent_grant_missing", message: "Bad token [REDACTED]",
			request: "",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, _ := appSecretsServer(t, func(w http.ResponseWriter, r *http.Request) {
				if test.retryAfter != "" {
					w.Header().Set("Retry-After", test.retryAfter)
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			})
			client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.ListEncryptedAppSecrets(context.Background(), "a", "Production", "", "")
			var refusal *AppSecretsError
			if !errors.As(err, &refusal) {
				t.Fatalf("error = %T %v", err, err)
			}
			if refusal.StatusCode != test.status || refusal.Code != test.code || refusal.Message != test.message ||
				string(refusal.Request) != test.request || refusal.ConnectionName != test.connectionName ||
				refusal.Class != test.cls || refusal.RetryAfter != test.wantRetry {
				t.Fatalf("refusal = %+v request=%s", refusal, refusal.Request)
			}
			if strings.Contains(err.Error(), liveValue) || strings.Contains(string(refusal.Request), liveValue) {
				t.Fatalf("a refusal carried a response value: %v", err)
			}
		})
	}
}

func TestAppSecretsNeverFollowRedirects(t *testing.T) {
	var targetHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer target.Close()
	server, _ := appSecretsServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/service/secrets/", http.StatusTemporaryRedirect)
	})
	client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.ListEncryptedAppSecrets(context.Background(), "a", "dev", "", "")
	var refusal *AppSecretsError
	if !errors.As(err, &refusal) || refusal.StatusCode != http.StatusTemporaryRedirect || targetHits.Load() != 0 {
		t.Fatalf("redirect: err=%v target hits=%d", err, targetHits.Load())
	}
	if err := client.CreateEncryptedAppSecrets(context.Background(), "a", "dev", []EncryptedAppSecretWrite{{Key: "K"}}); err == nil || targetHits.Load() != 0 {
		t.Fatalf("a write followed a redirect: err=%v target hits=%d", err, targetHits.Load())
	}
}

// The secrets calls share the Agent API transport, so inside a Phase AI
// session they never go through the data-plane proxy.
func TestAppSecretsTransportSkipsTheProxyInsideASession(t *testing.T) {
	for _, enabled := range []string{"1", ""} {
		t.Setenv("PHASE_AI_ENABLED", enabled)
		client, err := NewClient("https://console.phase.invalid", testToken("pss_agent", 1, ""), nil)
		if err != nil {
			t.Fatal(err)
		}
		transport, ok := devicekey.Unwrap(client.httpClient.Transport).(*http.Transport)
		if !ok || (transport.Proxy == nil) != (enabled == "1") || client.httpClient.CheckRedirect == nil {
			t.Fatalf("PHASE_AI_ENABLED=%q: proxy set=%t", enabled, ok && transport.Proxy != nil)
		}
	}
}

func TestAppSecretsResponseIsCapped(t *testing.T) {
	server, _ := appSecretsServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"key":"BIG","value":"` + strings.Repeat("x", maxResponseBytes) + `"}]`))
	})
	client, err := NewClient(server.URL, testToken("pss_agent", 1, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListEncryptedAppSecrets(context.Background(), "a", "dev", "", ""); err == nil ||
		!strings.Contains(err.Error(), "4 MiB") {
		t.Fatalf("oversized response: %v", err)
	}
}

func TestRefusalRequestMustBeABoundedObject(t *testing.T) {
	for _, raw := range []string{``, `null`, `"text"`, `[1]`, `{"a":`, `{"a":"` + strings.Repeat("x", maxRefusalRequestBytes) + `"}`} {
		if got := refusalRequest(json.RawMessage(raw)); got != nil {
			t.Fatalf("refusalRequest(%.40q) = %s", raw, got)
		}
	}
	for _, raw := range []string{
		`{"kind":"setup"}`,
		`{"kind":"setup","action":{"type":"agent_connection.unknown","version":1}}`,
		`{"kind":"access_change","action":{"type":"agent_connection.app_access","version":1,"appId":"a","environments":["dev"],"access":"read"}}`,
		`{"kind":"setup","action":{"type":"agent_connection.app_access","version":1,"appId":"a","environments":["dev"],"access":"read","value":"pasted"}}`,
		`{"kind":"setup","title":"line\nbreak","action":{"type":"agent_connection.app_access","version":1,"appId":"a","environments":["dev"],"access":"read"}}`,
	} {
		if got := refusalRequest(json.RawMessage(raw)); got != nil {
			t.Fatalf("refusalRequest kept a request the control API refuses: %s", raw)
		}
	}
	valid := " {\n \"kind\": \"access_change\", \"action\": {\"type\": \"agent_grant.renew\", \"version\": 1, \"connectionId\": \"c1\"}}"
	if got := refusalRequest(json.RawMessage(valid)); string(got) != `{"kind":"access_change","action":{"type":"agent_grant.renew","version":1,"connectionId":"c1"}}` {
		t.Fatalf("refusalRequest compacted = %s", got)
	}
}
