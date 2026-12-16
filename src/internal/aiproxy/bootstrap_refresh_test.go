package aiproxy

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

type manifestWriteOrderRecorder struct {
	*httptest.ResponseRecorder
	state                  *runtimeState
	wroteWhileStateHealthy bool
}

func (r *manifestWriteOrderRecorder) Write(payload []byte) (int, error) {
	r.state.mu.RLock()
	r.wroteWhileStateHealthy = r.state.healthy
	r.state.mu.RUnlock()
	return r.ResponseRecorder.Write(payload)
}

// configConsole is a Console that answers every config fetch with what config
// returns, and counts the fetches. Any other call fails the test: the
// manifest and discover are answered from the config the proxy holds.
func configConsole(t *testing.T, config func(w http.ResponseWriter) any) (*agentapi.Client, *atomic.Int32) {
	t.Helper()
	fetches := &atomic.Int32{}
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || !strings.HasSuffix(req.URL.Path, "/v1/agents/runtime/config/") {
			t.Errorf("the proxy called %s %s", req.Method, req.URL.Path)
			http.NotFound(w, req)
			return
		}
		var envelope agentapi.RuntimeEnvelope
		if err := json.NewDecoder(req.Body).Decode(&envelope); err != nil || envelope.Run != testRun || envelope.WorkflowID != "workflow-test" {
			t.Errorf("config call envelope = %+v, %v", envelope, err)
		}
		// The proxy is running: its fetch says so, so that a Connection
		// granted since that it cannot enforce is left out, not refused.
		if !envelope.Refresh {
			t.Errorf("a running proxy fetched its config without saying it is a refresh: %+v", envelope)
		}
		fetches.Add(1)
		if payload := config(w); payload != nil {
			_ = json.NewEncoder(w).Encode(payload)
		}
	}))
	t.Cleanup(console.Close)
	client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client, fetches
}

func TestManifestEnvironmentDriftRespondsBeforeRequestingRecycle(t *testing.T) {
	tests := []struct {
		name                string
		refreshed           map[string]any
		providerEnvironment phaseproxy.ProcessEnvironmentPlan
	}{
		{
			name:      "the refreshed config grants a Connection the processes were not started with",
			refreshed: customConfigPayload(2, packagedPostgresPayload()),
		},
		{
			name:                "provider environment differs",
			refreshed:           customConfigPayload(1),
			providerEnvironment: phaseproxy.ProcessEnvironmentPlan{Set: map[string]string{"STALE": "value"}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, fetches := configConsole(t, func(http.ResponseWriter) any { return test.refreshed })
			state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "runtime-only")
			if err != nil {
				t.Fatal(err)
			}
			defer state.destroy()
			state.decoys = newDecoyHistory()
			handler := &manifestHandler{state: state, providerEnvironment: test.providerEnvironment}
			request := httptest.NewRequest(http.MethodGet, ManifestURL, nil)
			response := &manifestWriteOrderRecorder{ResponseRecorder: httptest.NewRecorder(), state: state}

			handler.ServeManifestHTTP(response, request)

			if response.Code != http.StatusServiceUnavailable {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if fetches.Load() != 1 {
				t.Fatalf("the manifest fetched the config %d times, want once", fetches.Load())
			}
			if response.Header().Get("X-Phase-Error-Code") != ManifestRefreshRequiredCode {
				t.Fatalf("error code header = %q", response.Header().Get("X-Phase-Error-Code"))
			}
			if response.Header().Get("Retry-After") != "1" {
				t.Fatalf("Retry-After = %q", response.Header().Get("Retry-After"))
			}
			var payload struct {
				Error struct {
					Code      string         `json:"code"`
					Message   string         `json:"message"`
					Retryable bool           `json:"retryable"`
					Details   map[string]any `json:"details"`
				} `json:"error"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if payload.Error.Code != ManifestRefreshRequiredCode || !payload.Error.Retryable || payload.Error.Message == "" || payload.Error.Details == nil {
				t.Fatalf("payload=%+v", payload.Error)
			}
			if !response.wroteWhileStateHealthy {
				t.Fatal("runtime recycle was signaled before the manifest response body was written")
			}
			select {
			case fatal := <-state.fatal:
				if !errors.Is(fatal, airuntime.ErrSessionReprovisionRequired) {
					t.Fatalf("fatal=%v", fatal)
				}
			case <-time.After(time.Second):
				t.Fatal("manifest drift did not request runtime recycle")
			}
		})
	}
}

// A manifest whose refresh fails for a moment is refused, and that is all:
// the proxy is not recycled, and its health stays the periodic refresh's to
// decide.
func TestManifestRefreshFailureDoesNotRequestRecycle(t *testing.T) {
	for name, answer := range map[string]func(w http.ResponseWriter) any{
		"the Console is unavailable": func(w http.ResponseWriter) any {
			w.WriteHeader(http.StatusServiceUnavailable)
			return map[string]any{"error": map[string]any{"code": "unavailable", "message": "unavailable", "retryable": true}}
		},
		"the config changed while it was built": func(w http.ResponseWriter) any {
			w.WriteHeader(http.StatusConflict)
			return map[string]any{"error": map[string]any{"code": "agent_config_changed", "message": "again", "retryable": true}}
		},
		"a config for another run": func(http.ResponseWriter) any {
			payload := customConfigPayload(1)
			payload["run"] = "run-of-another-start-0000"
			return payload
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := configConsole(t, answer)
			state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "runtime-only")
			if err != nil {
				t.Fatal(err)
			}
			defer state.destroy()
			handler := &manifestHandler{state: state}
			response := httptest.NewRecorder()

			handler.ServeManifestHTTP(response, httptest.NewRequest(http.MethodGet, ManifestURL, nil))

			if response.Code != http.StatusBadGateway || response.Header().Get("X-Phase-Error-Code") != "agent_manifest_refresh_failed" {
				t.Fatalf("status=%d code=%q body=%s", response.Code, response.Header().Get("X-Phase-Error-Code"), response.Body.String())
			}
			select {
			case fatal := <-state.fatal:
				t.Fatalf("a refresh that failed for a moment ended the proxy: %v", fatal)
			default:
			}
			if err := state.availability(); err != nil {
				t.Fatalf("a manifest's failed refresh decided the proxy's health: %v", err)
			}
		})
	}
}

// A manifest whose refresh is told the access is revoked is refused, and the
// proxy ends for good.
func TestManifestRefreshEndsTheProxyWhenAccessIsRevoked(t *testing.T) {
	client, _ := configConsole(t, func(w http.ResponseWriter) any {
		w.WriteHeader(http.StatusUnauthorized)
		return map[string]any{"error": map[string]any{"code": "agent_access_revoked", "message": "The Agent is disabled.", "retryable": false}}
	})
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client), "runtime-only")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	response := httptest.NewRecorder()
	(&manifestHandler{state: state}).ServeManifestHTTP(response, httptest.NewRequest(http.MethodGet, ManifestURL, nil))
	if response.Code != http.StatusBadGateway || response.Header().Get("X-Phase-Error-Code") != "agent_manifest_refresh_failed" {
		t.Fatalf("status=%d code=%q body=%s", response.Code, response.Header().Get("X-Phase-Error-Code"), response.Body.String())
	}
	select {
	case fatal := <-state.fatal:
		if fatal != airuntime.ErrAccessRevoked {
			t.Fatalf("fatal = %v", fatal)
		}
	default:
		t.Fatal("revoked access did not end the proxy")
	}
	if state.availability() == nil {
		t.Fatal("revoked access left the proxy serving")
	}
}
