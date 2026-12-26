package aiproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
	"github.com/phasehq/cli/internal/remoteapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

const (
	ManifestHost = phaseproxy.ManifestHost
	ManifestPath = phaseproxy.ManifestPath
	ManifestURL  = phaseproxy.ManifestURL

	// ManifestRefreshRequiredCode is returned only when the authenticated
	// manifest detects that its process-visible environment has changed. Hook
	// wrappers may retry this one response after the managed daemon has started
	// its proxy again.
	ManifestRefreshRequiredCode = "agent_manifest_refresh_required"
)

type manifestHandler struct {
	state               *runtimeState
	ca                  *phaseproxy.CA
	proxy               remoteapi.Endpoint
	postgres            *remoteapi.Endpoint
	events              *eventBuffer
	processEnvironment  phaseproxy.ProcessEnvironmentPlan
	providerEnvironment phaseproxy.ProcessEnvironmentPlan
}

func (h *manifestHandler) matchesManifest(req *http.Request) bool {
	return req != nil && req.URL != nil && req.URL.IsAbs() && req.URL.Scheme == "http" &&
		strings.EqualFold(req.URL.Host, ManifestHost) && req.URL.EscapedPath() == ManifestPath
}

func (h *manifestHandler) ServeManifestHTTP(w http.ResponseWriter, req *http.Request) {
	if !h.matchesManifest(req) || req.Method != http.MethodGet || req.URL.RawQuery != "" ||
		req.URL.Fragment != "" || req.URL.User != nil {
		h.writeManifestFailure(w, req, http.StatusBadRequest, "invalid_agent_manifest_request", "unclassifiable_request")
		return
	}
	h.serveManifest(w, req)
}

// serveManifest answers with the proxy's setup, from the config it holds once
// it has fetched it again. A manifest that was served leaves no event: it is
// Phase's own plumbing, asked for before every wrapped command, and says
// nothing of what the Agent did. One that was refused does.
func (h *manifestHandler) serveManifest(w http.ResponseWriter, req *http.Request) {
	if _, err := h.state.refreshConfig(req.Context()); errors.Is(err, airuntime.ErrSessionReprovisionRequired) {
		h.writeManifestRefreshRequired(w, req)
		return
	} else if err != nil {
		h.writeManifestFailure(w, req, http.StatusBadGateway, "agent_manifest_refresh_failed", "config_refresh_failed")
		// Only what is final ends the proxy here: its health on a transient
		// failure is the periodic refresh's to decide.
		h.state.settleRefresh(err)
		return
	}
	discover, err := h.state.discover()
	if err != nil {
		h.writeManifestFailure(w, req, http.StatusBadGateway, "invalid_agent_manifest_discover", "discover_invalid")
		return
	}
	// Reject proxy-only material before classifying a process-visible mismatch
	// as retryable: a leak must never read as a routine lifecycle refresh.
	if err := sanitizeManifestDiscover(discover, h.state.manifestForbiddenSecrets()); err != nil {
		h.writeManifestFailure(w, req, http.StatusBadGateway, "unsafe_agent_manifest_response", "manifest_redaction_failed")
		return
	}
	providerEnvironment, err := manifestProcessEnvironment(discover)
	if err != nil {
		h.writeManifestFailure(w, req, http.StatusBadGateway, "invalid_agent_manifest_environment", "manifest_environment_invalid")
		return
	}
	if !reflect.DeepEqual(h.withRetiredEnvironment(providerEnvironment), h.providerEnvironment) {
		h.writeManifestRefreshRequired(w, req)
		return
	}
	caPEM := h.ca.CertificatePEM()
	if len(caPEM) == 0 {
		h.writeManifestFailure(w, req, http.StatusBadGateway, "agent_manifest_ca_unavailable", "manifest_ca_unavailable")
		return
	}
	response := remoteapi.ManifestResponse{
		SchemaVersion:    agentapi.SchemaVersion,
		ConfigGeneration: discover.ConfigGeneration, Proxy: h.proxy, Postgres: h.postgres,
		CACertificatePEM:   string(caPEM),
		Links:              publicControlLinks(),
		ProcessEnvironment: cloneProcessEnvironmentPlan(h.processEnvironment),
		Discover:           *discover,
	}
	payload, err := json.Marshal(response)
	if err != nil || manifestPayloadContains(payload, h.state.manifestPayloadForbiddenSecrets()) {
		h.writeManifestFailure(w, req, http.StatusBadGateway, "unsafe_agent_manifest_response", "manifest_redaction_failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	_, _ = w.Write(payload)
}

// withRetiredEnvironment puts back the variables that custom Connections
// removed from the running proxy had exported, so their removal alone does
// not read as drift. Every other difference from the environment the proxy
// started with still recycles it.
func (h *manifestHandler) withRetiredEnvironment(plan phaseproxy.ProcessEnvironmentPlan) phaseproxy.ProcessEnvironmentPlan {
	restored, copied := plan, false
	for name, value := range h.providerEnvironment.Set {
		if _, set := plan.Set[name]; set {
			continue
		}
		if retired, ok := h.state.retiredEnvironmentValue(name); !ok || retired != value {
			continue
		}
		if !copied {
			restored, copied = cloneProcessEnvironmentPlan(plan), true
		}
		restored.Set[name] = value
	}
	return restored
}

func cloneProcessEnvironmentPlan(plan phaseproxy.ProcessEnvironmentPlan) phaseproxy.ProcessEnvironmentPlan {
	set := make(map[string]string, len(plan.Set))
	for key, value := range plan.Set {
		set[key] = value
	}
	return phaseproxy.ProcessEnvironmentPlan{Set: set, Unset: append([]string(nil), plan.Unset...)}
}

func manifestProcessEnvironment(discover *agentapi.DiscoverResponse) (phaseproxy.ProcessEnvironmentPlan, error) {
	config := &agentapi.RuntimeConfig{ConfigEnv: discover.ConfigEnv}
	for _, c := range discover.Connections {
		encoded, err := json.Marshal(c.AgentEnv)
		if err != nil {
			return phaseproxy.ProcessEnvironmentPlan{}, err
		}
		var env agentapi.AgentEnvironment
		if err := json.Unmarshal(encoded, &env); err != nil {
			return phaseproxy.ProcessEnvironmentPlan{}, err
		}
		config.Connections = append(config.Connections, agentapi.Connection{ConnectionID: c.ConnectionID, ServiceType: c.ServiceType, Hosts: c.Hosts, Injection: c.Injection, Injections: c.Injections, Identifiers: c.Identifiers, DecoyMaterial: c.DecoyMaterial, ConnectionConfig: c.ConnectionConfig, ConfigEnv: c.ConfigEnv, AgentEnv: env, EnvironmentBindings: c.EnvironmentBindings})
	}
	return (&airuntime.ProxySession{Config: config}).ProviderProcessEnvironment()
}

func (h *manifestHandler) writeManifestFailure(w http.ResponseWriter, req *http.Request, status int, code, reason string) {
	writeProxyError(w, &requestFailure{status: status, code: code, message: "The Phase Agent manifest request was rejected."})
	if h.events != nil {
		decision, outcome := "block", "denied"
		if status >= 500 {
			decision, outcome = "error", "error"
		}
		h.events.Emit(newRequestEvent(nil, req.Method, ManifestHost, 80, ManifestPath, decision, outcome, reason, status, 0, "none"))
	}
}

// writeManifestRefreshRequired deliberately writes the complete retryable
// response before signaling the engine supervisor. The draining handler keeps
// this request alive while the old engine shuts down, so callers can classify
// the response and wait for the proxy's next start instead of seeing a generic
// authentication failure.
func (h *manifestHandler) writeManifestRefreshRequired(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Retry-After", "1")
	w.Header().Set("X-Phase-Error-Code", ManifestRefreshRequiredCode)
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
		"code": ManifestRefreshRequiredCode, "message": "The Phase AI session is refreshing.",
		"retryable": true, "details": map[string]any{},
	}})
	if h.events != nil {
		h.events.Emit(newRequestEvent(nil, req.Method, ManifestHost, 80, ManifestPath, "error", "error", "manifest_environment_reprovision_required", http.StatusServiceUnavailable, 0, "none"))
	}
	h.state.fail(fmt.Errorf("%w: the Agent manifest detected a changed process environment", airuntime.ErrSessionReprovisionRequired))
}

// sanitizeManifestDiscover refuses a discover answer that holds anything the
// Agent must not read. The answer is built without live values; this is the
// check that it stayed so.
func sanitizeManifestDiscover(discover *agentapi.DiscoverResponse, forbidden []string) error {
	if discover == nil {
		return errors.New("missing discover response")
	}
	payload, err := json.Marshal(discover)
	if err != nil || manifestPayloadContains(payload, forbidden) {
		return errors.New("discover response contains proxy-only material")
	}
	return nil
}

func manifestPayloadContains(payload []byte, forbidden []string) bool {
	lowered := bytes.ToLower(payload)
	for _, proxyOnlyMember := range []string{"secretmaterial", "sealedmaterial", "wrappedkey"} {
		if bytes.Contains(lowered, []byte(proxyOnlyMember)) {
			return true
		}
	}
	for _, value := range forbidden {
		if value == "" {
			continue
		}
		if bytes.Contains(payload, []byte(value)) {
			return true
		}
		encoded, err := json.Marshal(value)
		if err == nil && len(encoded) >= 2 && bytes.Contains(payload, encoded[1:len(encoded)-1]) {
			return true
		}
	}
	return false
}

func containsAny(value string, forbidden []string) bool {
	for _, candidate := range forbidden {
		if candidate != "" && strings.Contains(value, candidate) {
			return true
		}
	}
	return false
}
