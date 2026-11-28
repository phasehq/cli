package aiproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/phasehq/cli/internal/agentapi"
	sdkagents "github.com/phasehq/cli/internal/agentsdk"
	"github.com/phasehq/cli/internal/airuntime"
	"github.com/phasehq/cli/internal/remoteapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

const (
	// A Workflow context of 16384 characters can take up to four bytes each,
	// before JSON escaping.
	maxControlBodyBytes        = 128 << 10
	maxControlWaitSeconds      = 300
	defaultControlPollInterval = 5 * time.Second
)

var controlIdentifier = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
var controlServiceType = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var controlPollInterval = defaultControlPollInterval
var errApprovedRequestRefreshFailed = errors.New("approved Agent request refresh failed")

type controlHandler struct {
	state        *runtimeState
	environments *connectionEnvironmentCompiler
	leak         *leakGuard
	// flows says which control requests a tunnel brought. harness says an AI
	// tool was started behind this proxy, and tool names it when it is one the
	// leak protection table lists. Both answer POST /v1/interception.
	flows   *flowNotes
	harness bool
	tool    string
	// waits holds how long each request has been waited on (controlWaitWindow).
	waits requestWaits
}

// ServeProxyHTTP serves control routes at the reserved phase.invalid origin.
// The proxy boundary has already authenticated the process-local capability,
// and this origin is intercepted before any resolver or upstream transport.
func (h *controlHandler) ServeProxyHTTP(w http.ResponseWriter, req *http.Request) {
	if req == nil || req.URL == nil || !req.URL.IsAbs() || req.URL.Scheme != "http" ||
		!strings.EqualFold(req.URL.Host, ManifestHost) || req.URL.User != nil ||
		req.URL.Fragment != "" {
		writeControlError(w, http.StatusBadRequest, "invalid_proxy_control_request", "The Phase AI control request is invalid.", false)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if req.Method == http.MethodPost && browserMutation(req) {
		writeControlError(w, http.StatusForbidden, "browser_control_mutation_rejected", "Browser-originated Phase AI control mutations are not accepted.", false)
		return
	}
	h.serveRoutes(w, req)
}

func (h *controlHandler) serveRoutes(w http.ResponseWriter, req *http.Request) {
	path := req.URL.EscapedPath()
	waitRoute := (req.Method == http.MethodPost && path == "/v1/requests") ||
		(req.Method == http.MethodGet && strings.HasPrefix(path, "/v1/requests/"))
	contextRoute := req.Method == http.MethodGet && path == "/v1/context"
	if req.URL.RawQuery != "" && !waitRoute && !contextRoute {
		writeControlError(w, http.StatusBadRequest, "invalid_control_query", "The Phase AI control query is invalid.", false)
		return
	}
	switch {
	case req.Method == http.MethodGet && path == "/v1/connections":
		h.connections(w)
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/v1/connections/"):
		if id, ok := exactControlID(path, "/v1/connections/", "/environment"); ok {
			h.connectionEnvironment(w, req, id)
			return
		}
		id, ok := exactControlID(path, "/v1/connections/", "")
		if !ok {
			writeControlError(w, http.StatusBadRequest, "invalid_connection_id", "The Connection ID is invalid.", false)
			return
		}
		h.connection(w, id)
	case req.Method == http.MethodGet && path == "/v1/status":
		h.status(w)
	case req.Method == http.MethodPost && path == "/v1/inventory/key":
		h.inventoryKey(w, req)
	case req.Method == http.MethodPost && path == "/v1/inventory":
		h.addInventory(w, req)
	case req.Method == http.MethodPost && path == "/v1/interception":
		h.interception(w, req)
	case req.Method == http.MethodGet && path == "/v1/presets":
		h.presets(w, req)
	case req.Method == http.MethodGet && path == "/v1/hints":
		h.hints(w, req)
	case req.Method == http.MethodGet && path == "/v1/capabilities":
		h.capabilities(w, req)
	case req.Method == http.MethodGet && path == "/v1/context":
		h.context(w, req)
	case req.Method == http.MethodGet && path == "/v1/discover":
		h.discover(w, req)
	case req.Method == http.MethodGet && path == "/v1/requests":
		h.listRequests(w, req)
	case req.Method == http.MethodPost && strings.HasPrefix(path, "/v1/requests/") && strings.HasSuffix(path, "/cancel"):
		id, ok := exactControlID(path, "/v1/requests/", "/cancel")
		if !ok {
			writeControlError(w, http.StatusBadRequest, "invalid_request_id", "The request ID is invalid.", false)
			return
		}
		h.cancelRequest(w, req, id)
	case req.Method == http.MethodPost && path == "/v1/requests":
		h.createRequest(w, req)
	case req.Method == http.MethodGet && strings.HasPrefix(path, "/v1/requests/"):
		requestID, ok := exactControlID(path, "/v1/requests/", "")
		if !ok {
			writeControlError(w, http.StatusBadRequest, "invalid_request_id", "The request ID is invalid.", false)
			return
		}
		h.pollRequest(w, req, requestID)
	case req.Method == http.MethodPost && (path == "/v1/revoke" || path == "/v1/rotate"):
		// These take no body, so a client that follows an upstream's redirect
		// could send one; the CLI's own callers mark theirs.
		if req.Header.Get(phaseproxy.ControlIntentHeader) != "1" {
			writeControlError(w, http.StatusForbidden, "control_intent_required", "This Phase AI control route accepts only the Phase CLI's own calls.", false)
			return
		}
		if path == "/v1/revoke" {
			h.revoke(w, req)
		} else {
			h.rotate(w, req)
		}
	case req.Method == http.MethodPost && path == "/v1/refresh":
		h.refresh(w, req)
	default:
		writeControlError(w, http.StatusNotFound, "control_route_not_found", "The local control route was not found.", false)
	}
}

func publicControlLinks() remoteapi.ControlLinks {
	return remoteapi.ControlLinks{
		ListRequests:          phaseproxy.ControlURL + "/v1/requests",
		CancelRequest:         phaseproxy.ControlURL + "/v1/requests/{requestId}/cancel",
		ConnectionEnvironment: phaseproxy.ControlURL + "/v1/connections/{connectionId}/environment",
		Connections:           phaseproxy.ControlURL + "/v1/connections",
		Connection:            phaseproxy.ControlURL + "/v1/connections/{connectionId}",
		Capabilities:          phaseproxy.ControlURL + "/v1/capabilities",
		Status:                phaseproxy.ControlURL + "/v1/status",
		Context:               phaseproxy.ControlURL + "/v1/context",
		CreateRequest:         phaseproxy.ControlURL + "/v1/requests",
		PollRequest:           phaseproxy.ControlURL + "/v1/requests/{requestId}",
		Presets:               phaseproxy.ControlURL + "/v1/presets",
		Hints:                 phaseproxy.ControlURL + "/v1/hints",
	}
}

func (h *controlHandler) capabilities(w http.ResponseWriter, req *http.Request) {
	credential := h.state.currentBackendCredential()
	response, err := h.state.client.Capabilities(req.Context(), h.state.sessionUID, credential)
	if err != nil {
		h.writeForward(w, nil, err)
		return
	}
	if response == nil || response.SessionUID != h.state.sessionUID || response.Validate() != nil {
		writeControlError(w, http.StatusBadGateway, "unsafe_agent_capabilities_response", "The Phase control plane returned invalid Agent capabilities.", false)
		return
	}
	payload, err := json.Marshal(response)
	if err != nil || manifestPayloadContains(payload, append(h.state.manifestForbiddenSecrets(), credential.Reveal())) {
		writeControlError(w, http.StatusBadGateway, "unsafe_agent_capabilities_response", "The Phase control plane returned unsafe Agent capabilities.", false)
		return
	}
	h.writeForward(w, response, nil)
}

func (h *controlHandler) status(w http.ResponseWriter) {
	h.writeForward(w, remoteapi.StatusResponse{
		SchemaVersion:  agentapi.SchemaVersion,
		Kind:           "phase.ai.status",
		SafeToPrint:    true,
		Connections:    h.state.statusConnections(time.Now()),
		Links:          publicControlLinks(),
		LeakProtection: h.leakStatus(),
	}, nil)
}

func (h *controlHandler) context(w http.ResponseWriter, req *http.Request) {
	serviceType, err := controlContextServiceType(req)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_context_query", "Context accepts at most one valid serviceType query parameter.", false)
		return
	}
	response, err := h.state.client.ContextForService(req.Context(), h.state.sessionUID, h.state.currentBackendCredential(), serviceType)
	if err != nil {
		h.writeForward(w, nil, err)
		return
	}
	if response == nil || response.SchemaVersion != agentapi.SchemaVersion || response.SessionUID != h.state.sessionUID ||
		(serviceType != "" && response.ServiceType != strings.ToLower(serviceType)) ||
		(serviceType == "" && response.ServiceType != "") ||
		containsAny(response.Markdown, append(h.state.manifestForbiddenSecrets(), h.state.currentBackendCredential().Reveal())) {
		writeControlError(w, http.StatusBadGateway, "unsafe_agent_context_response", "The Phase control plane returned unsafe Agent context.", false)
		return
	}
	h.writeForward(w, response, nil)
}

func controlContextServiceType(req *http.Request) (string, error) {
	if req == nil || req.URL == nil || req.URL.RawQuery == "" {
		return "", nil
	}
	query, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(query) != 1 || len(query["serviceType"]) != 1 {
		return "", errors.New("invalid context query")
	}
	serviceType := strings.TrimSpace(query.Get("serviceType"))
	if !controlServiceType.MatchString(serviceType) {
		return "", errors.New("invalid context service type")
	}
	return serviceType, nil
}

func (h *controlHandler) discover(w http.ResponseWriter, req *http.Request) {
	credential := h.state.currentBackendCredential()
	response, err := h.state.client.Discover(req.Context(), h.state.sessionUID, credential)
	if err != nil {
		h.writeForward(w, nil, err)
		return
	}
	if response == nil || response.SchemaVersion != agentapi.SchemaVersion || response.SessionUID != h.state.sessionUID ||
		sanitizeManifestDiscover(response, credential.Reveal(), h.state.manifestForbiddenSecrets()) != nil ||
		h.state.applyTrustedDiscoverAuthorization(response) != nil {
		writeControlError(w, http.StatusBadGateway, "unsafe_agent_discover_response", "The Phase control plane returned unsafe Agent discovery data.", false)
		return
	}
	h.writeForward(w, response, nil)
}

func (h *controlHandler) refresh(w http.ResponseWriter, req *http.Request) {
	if err := decodeOptionalEmptyJSONObject(req.Body); err != nil {
		writeControlError(w, http.StatusBadRequest, "unexpected_request_body", "Refresh accepts only an empty body or an empty JSON object.", false)
		return
	}
	config, err := h.state.refreshConfig(req.Context())
	if err != nil {
		h.handleConfigRefreshFailure(err)
		h.writeForward(w, nil, err)
		return
	}
	h.writeForward(w, agentapi.RefreshResponse{
		SchemaVersion: agentapi.SchemaVersion, SessionUID: h.state.sessionUID,
		ConfigGeneration: config.ConfigGeneration, Refreshed: true,
	}, nil)
}

func (h *controlHandler) createRequest(w http.ResponseWriter, req *http.Request) {
	wait, err := controlWait(req)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_control_wait", "wait must be one whole number of seconds from 0 through 300.", false)
		return
	}
	if !controlJSONContentType(req) {
		writeControlError(w, http.StatusUnsupportedMediaType, "invalid_control_content_type", "The request Content-Type must be application/json.", false)
		return
	}
	var request agentapi.CreateRequestRequest
	if err := decodeControlJSON(req.Body, &request); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_control_request", "The request body is invalid.", false)
		return
	}
	request.ConnectionID = strings.TrimSpace(request.ConnectionID)
	request.CredentialID = strings.TrimSpace(request.CredentialID)
	request.Markdown = strings.TrimSpace(request.Markdown)
	request.Title = strings.TrimSpace(request.Title)
	request.Action = sdkagents.NormalizeRequestAction(request.Action)
	// The action is what a member reviews, so a request that carries one may
	// leave the justification out; it is then forwarded as an empty string.
	if (request.SchemaVersion != 0 && request.SchemaVersion != agentapi.SchemaVersion) ||
		(request.Markdown == "" && request.Action == nil) || len(request.Markdown) > 16<<10 ||
		(request.DedupKey != "" && !controlIdentifier.MatchString(request.DedupKey)) ||
		!validCreateRequest(request) {
		writeControlError(w, http.StatusBadRequest, "invalid_control_request", "Use setup with serviceType or credential_update with connectionId and credentialId; credentialProvider, credentialName, markdown, and an optional dedupKey are required. Or send an action of a known type with version 1 under its request kind; an action never carries a secret value. durationSeconds, when sent, is a positive whole number on a request that ends in access.", false)
		return
	}
	response, statusCode, err := h.state.client.CreateRequestWithStatus(req.Context(), request, h.state.currentBackendCredential())
	if err == nil {
		response, err = h.finishRequest(req, response, wait)
	}
	if err == nil {
		h.waits.note(response, time.Now())
		h.markWaitEnded(response)
	}
	if errors.Is(err, errApprovedRequestRefreshFailed) {
		writeControlError(w, http.StatusBadGateway, "approved_request_refresh_failed", "The request was approved, but the Phase proxy could not safely apply the updated Connection configuration or credential. Do not retry the connection until Phase status reports it as ready.", true)
		return
	}
	h.screenResolutionNote(response)
	h.writeForwardStatus(w, response, statusCode, err)
	h.applyRequestRuntimeAction(response, err)
}

// withheldResolutionNote stands in for a member's note the Agent may not read.
const withheldResolutionNote = "Phase withheld this note because it held a credential value."

// screenResolutionNote keeps a member's note on a request from the Agent when
// it holds a live credential value or the session's own credential, the same
// values the answers of /v1/context and /v1/capabilities are screened for.
// Only the note is withheld: the request's outcome still reaches the Agent.
// It runs after an approval's refresh, so a value that approval just made
// live is screened for as well.
func (h *controlHandler) screenResolutionNote(response *agentapi.RequestResponse) {
	if response == nil || response.ResolutionNote == "" {
		return
	}
	if containsAny(response.ResolutionNote, append(h.state.manifestForbiddenSecrets(), h.state.currentBackendCredential().Reveal())) {
		response.ResolutionNote = withheldResolutionNote
		return
	}
	// An approval that needs a new session leaves what it added out of this
	// one, so the note cannot be checked for that credential.
	if response.RuntimeAction == agentapi.RequestRuntimeActionRestartRequired {
		response.ResolutionNote = uncheckedResolutionNote
	}
}

// uncheckedResolutionNote stands in for a note on an approval whose new
// credential the running session does not hold.
const uncheckedResolutionNote = "Phase withheld this note because the credential this approval added is not loaded in this session, so the note could not be checked for it."

func validCreateRequest(request agentapi.CreateRequestRequest) bool {
	if request.RelatedRequestID != "" && !controlIdentifier.MatchString(request.RelatedRequestID) {
		return false
	}
	if request.SchemaVersion != 0 && request.SchemaVersion != agentapi.SchemaVersion {
		return false
	}
	if !sdkagents.ValidRequestTitle(request.Title) ||
		!sdkagents.ValidRequestDuration(sdkagents.RequestKind(request.Kind), request.DurationSeconds) {
		return false
	}
	if request.Action != nil {
		return validActionRequest(request)
	}
	if len(request.CredentialProvider) > 64 || !controlIdentifier.MatchString(request.CredentialProvider) ||
		request.CredentialName == "" || request.CredentialName != strings.TrimSpace(request.CredentialName) ||
		len(request.CredentialName) > 64 || strings.IndexFunc(request.CredentialName, unicode.IsControl) >= 0 {
		return false
	}
	switch request.Kind {
	case "setup":
		return request.ConnectionID == "" && request.CredentialID == "" &&
			len(request.ServiceType) <= 64 && controlIdentifier.MatchString(request.ServiceType)
	case "credential_update":
		return controlIdentifier.MatchString(request.ConnectionID) &&
			controlIdentifier.MatchString(request.CredentialID) && request.ServiceType == ""
	default:
		return false
	}
}

// validActionRequest covers a request that carries an action: a change to a
// custom Connection, to this Workflow's access, or to its saved context. The
// action stays opaque apart from its type, version, the rule that it carries
// no secret value and the few members a type checks locally (see
// agentsdk.ValidateRequestAction), so a member the Console adds later is
// forwarded untouched. The packaged-service members are optional beside an
// action and keep their usual limits when present.
func validActionRequest(request agentapi.CreateRequestRequest) bool {
	if sdkagents.ValidateRequestAction(sdkagents.RequestKind(request.Kind), request.Action) != nil {
		return false
	}
	for _, identifier := range []string{request.CredentialProvider, request.ServiceType} {
		if identifier != "" && (len(identifier) > 64 || !controlIdentifier.MatchString(identifier)) {
			return false
		}
	}
	for _, identifier := range []string{request.ConnectionID, request.CredentialID} {
		if identifier != "" && !controlIdentifier.MatchString(identifier) {
			return false
		}
	}
	return request.CredentialName == strings.TrimSpace(request.CredentialName) && len(request.CredentialName) <= 64 &&
		strings.IndexFunc(request.CredentialName, unicode.IsControl) < 0
}

func (h *controlHandler) pollRequest(w http.ResponseWriter, req *http.Request, requestID string) {
	wait, err := controlWait(req)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_control_wait", "wait must be one whole number of seconds from 0 through 300.", false)
		return
	}
	if !controlIdentifier.MatchString(requestID) {
		writeControlError(w, http.StatusBadRequest, "invalid_request_id", "The request ID is invalid.", false)
		return
	}
	// A request is waited on for controlWaitWindow in all. Past that, and for
	// any call that does not wait, the Console is asked once, and not at all
	// when it was asked a moment ago and the request was pending.
	started := time.Now()
	wait = h.waits.grant(requestID, wait, started)
	if wait > 0 {
		granted := wait
		defer func() { h.waits.giveBack(requestID, granted-time.Since(started)) }()
	} else if recent := h.waits.recent(requestID, started); recent != nil {
		h.markWaitEnded(recent)
		h.writeForward(w, recent, nil)
		return
	}
	var response *agentapi.RequestResponse
	if wait > 0 {
		waitContext, cancelWait := context.WithTimeout(req.Context(), wait)
		response, err = h.state.client.PollRequest(waitContext, requestID, h.state.currentBackendCredential())
		if err != nil && req.Context().Err() == nil && errors.Is(waitContext.Err(), context.DeadlineExceeded) {
			response = &agentapi.RequestResponse{ID: requestID, Status: "pending"}
			err = nil
		} else if err == nil && req.Context().Err() == nil && errors.Is(waitContext.Err(), context.DeadlineExceeded) {
			response = &agentapi.RequestResponse{ID: requestID, Status: "pending"}
		} else if req.Context().Err() != nil {
			err = req.Context().Err()
		}
		if err == nil && response.ID != requestID {
			err = errors.New("Phase returned the wrong Agent request")
		}
		if err == nil {
			response, err = h.finishRequestWithin(req, response, waitContext, false)
		}
		cancelWait()
	} else {
		response, err = h.state.client.PollRequest(req.Context(), requestID, h.state.currentBackendCredential())
		if err == nil && response.ID != requestID {
			err = errors.New("Phase returned the wrong Agent request")
		}
		if err == nil {
			response, err = h.finishRequestWithin(req, response, nil, false)
		}
	}
	if errors.Is(err, errApprovedRequestRefreshFailed) {
		writeControlError(w, http.StatusBadGateway, "approved_request_refresh_failed", "The request was approved, but the Phase proxy could not safely apply the updated Connection configuration or credential. Do not retry the connection until Phase status reports it as ready.", true)
		return
	}
	h.screenResolutionNote(response)
	if err == nil {
		h.waits.note(response, time.Now())
		h.markWaitEnded(response)
	}
	h.writeForward(w, response, err)
	h.applyRequestRuntimeAction(response, err)
}

func (h *controlHandler) finishRequest(req *http.Request, response *agentapi.RequestResponse, wait time.Duration) (*agentapi.RequestResponse, error) {
	if response != nil && wait > 0 {
		// The request has its id only now: the wait comes off its window.
		started := time.Now()
		wait = h.waits.grant(response.ID, wait, started)
		granted, id := wait, response.ID
		defer func() { h.waits.giveBack(id, granted-time.Since(started)) }()
	}
	if wait <= 0 {
		return h.finishRequestWithin(req, response, nil, true)
	}
	waitContext, cancelWait := context.WithTimeout(req.Context(), wait)
	defer cancelWait()
	return h.finishRequestWithin(req, response, waitContext, true)
}

// markWaitEnded tells the Agent, on a pending answer, that Phase has stopped
// waiting on the request: asking again answers at once, so there is nothing
// to loop on, and the next check is for when the human says they answered.
func (h *controlHandler) markWaitEnded(response *agentapi.RequestResponse) {
	if response != nil && strings.EqualFold(response.Status, "pending") && h.waits.ended(response.ID) {
		response.WaitEnded = true
	}
}

func (h *controlHandler) finishRequestWithin(req *http.Request, response *agentapi.RequestResponse, waitContext context.Context, requirePendingApprovalURL bool) (*agentapi.RequestResponse, error) {
	if response == nil || !controlIdentifier.MatchString(response.ID) {
		return nil, errors.New("Phase returned an invalid Agent request")
	}
	requestID := response.ID
	// The proxy's own to say, whatever the Console sent.
	response.WaitEnded = false
	if err := validateRequestApprovalURL(response, requestID, requirePendingApprovalURL); err != nil {
		return nil, errors.New("Phase returned an invalid Agent approval URL")
	}
	if strings.EqualFold(response.Status, "pending") && waitContext != nil {
		for strings.EqualFold(response.Status, "pending") {
			timer := time.NewTimer(pollInterval())
			select {
			case <-req.Context().Done():
				timer.Stop()
				return nil, req.Context().Err()
			case <-waitContext.Done():
				timer.Stop()
				if req.Context().Err() != nil {
					return nil, req.Context().Err()
				}
				break
			case <-timer.C:
			}
			if waitContext.Err() != nil {
				break
			}
			polled, err := h.state.client.PollRequest(waitContext, requestID, h.state.currentBackendCredential())
			if err != nil {
				if req.Context().Err() != nil {
					return nil, req.Context().Err()
				}
				if errors.Is(waitContext.Err(), context.DeadlineExceeded) {
					break
				}
				return nil, err
			}
			if req.Context().Err() != nil {
				return nil, req.Context().Err()
			}
			if errors.Is(waitContext.Err(), context.DeadlineExceeded) {
				break
			}
			if polled == nil || polled.ID != requestID {
				return nil, errors.New("Phase returned the wrong Agent request")
			}
			if err := validateRequestApprovalURL(polled, requestID, false); err != nil {
				return nil, err
			}
			polled.WaitEnded = false
			response = polled
		}
	}
	if strings.EqualFold(response.Status, "pending") {
		if response.RuntimeAction != "" {
			return nil, errors.New("Phase returned a runtime action for a pending Agent request")
		}
		response.PollURL = phaseproxy.ControlURL + "/v1/requests/" + response.ID
		return response, nil
	}
	response.PollURL = ""
	// A custom Connection is its own credential, so a request about one may
	// name only the Connection.
	if response.CredentialID == "" && len(response.Action) > 0 {
		response.CredentialID = response.ConnectionID
	}
	if response.Kind == "credential_update" && strings.EqualFold(response.Status, "approved") {
		if !controlIdentifier.MatchString(response.CredentialID) ||
			!controlIdentifier.MatchString(response.ConnectionID) || !controlIdentifier.MatchString(response.GrantID) {
			err := errors.New("approved credential update response omitted its target mapping")
			h.state.setUnhealthy()
			return nil, errors.Join(errApprovedRequestRefreshFailed, err)
		}
		config, err := h.state.refreshConfig(req.Context())
		if err != nil {
			if errors.Is(err, airuntime.ErrSessionReprovisionRequired) {
				if !sessionConfigHasTarget(config, response.GrantID, response.ConnectionID, response.CredentialID) {
					h.state.setUnhealthy()
					return nil, errors.Join(errApprovedRequestRefreshFailed, errors.New("refreshed config substituted the updated credential target"))
				}
				response.RuntimeAction = agentapi.RequestRuntimeActionRestartRequired
				return response, nil
			}
			h.handleConfigRefreshFailure(err)
			return nil, errors.Join(errApprovedRequestRefreshFailed, err)
		}
		if !h.state.hasBindingTarget(response.GrantID, response.ConnectionID, response.CredentialID) {
			err := errors.New("refreshed config did not activate the updated credential target")
			h.state.setUnhealthy()
			return nil, errors.Join(errApprovedRequestRefreshFailed, err)
		}
		if response.RuntimeAction != "" && response.RuntimeAction != agentapi.RequestRuntimeActionRetry {
			return nil, errors.New("Phase returned an invalid runtime action for an approved credential update request")
		}
		response.RuntimeAction = agentapi.RequestRuntimeActionRetry
	}
	if isConnectionChangeRequest(response.Kind) && strings.EqualFold(response.Status, "approved") {
		if response.RuntimeAction != "" && response.RuntimeAction != agentapi.RequestRuntimeActionRestartRequired &&
			response.RuntimeAction != agentapi.RequestRuntimeActionRetry {
			return nil, errors.New("Phase returned an invalid runtime action for an approved Connection change request")
		}
		// The proxy decides what the approval means for this runtime. A change
		// that leaves the Agent's environment alone, or a grant that is simply
		// gone, is applied to the running session by this refresh; anything
		// else needs a fresh session. A removed Connection may already have
		// left with an earlier refresh, which is the same outcome.
		if _, err := h.state.refreshConfig(req.Context()); err == nil {
			response.RuntimeAction = agentapi.RequestRuntimeActionRetry
		} else if errors.Is(err, airuntime.ErrSessionReprovisionRequired) {
			response.RuntimeAction = agentapi.RequestRuntimeActionRestartRequired
		} else {
			h.handleConfigRefreshFailure(err)
			return nil, errors.Join(errApprovedRequestRefreshFailed, err)
		}
	}
	if isAccessChangeRequest(response.Kind) && strings.EqualFold(response.Status, "approved") {
		if response.RuntimeAction != "" && response.RuntimeAction != agentapi.RequestRuntimeActionRestartRequired &&
			response.RuntimeAction != agentapi.RequestRuntimeActionRetry {
			return nil, errors.New("Phase returned an invalid runtime action for an approved access change request")
		}
		// A temporary allow and a later expiry are enforced by the proxy alone,
		// so this refresh applies them to the running session: retry. Only
		// renewed access to a Connection that had already left the session,
		// and that exports something to the Agent's environment, needs a fresh
		// session.
		if _, err := h.state.refreshConfig(req.Context()); err == nil {
			response.RuntimeAction = agentapi.RequestRuntimeActionRetry
		} else if errors.Is(err, airuntime.ErrSessionReprovisionRequired) {
			response.RuntimeAction = agentapi.RequestRuntimeActionRestartRequired
		} else {
			h.handleConfigRefreshFailure(err)
			return nil, errors.Join(errApprovedRequestRefreshFailed, err)
		}
	}
	if response.Kind == string(sdkagents.RequestContextUpdate) && strings.EqualFold(response.Status, "approved") {
		// The context is read from the Console each time it is asked for, so
		// there is nothing to apply here.
		if response.RuntimeAction != "" && response.RuntimeAction != agentapi.RequestRuntimeActionRetry {
			return nil, errors.New("Phase returned an invalid runtime action for an approved context update request")
		}
		response.RuntimeAction = agentapi.RequestRuntimeActionRetry
	}
	if isSetupRequest(response.Kind) && strings.EqualFold(response.Status, "approved") {
		if !controlIdentifier.MatchString(response.CredentialID) ||
			!controlIdentifier.MatchString(response.ConnectionID) ||
			!controlIdentifier.MatchString(response.GrantID) {
			return nil, errors.New("approved setup request omitted its fulfilled target mapping")
		}
		if response.RuntimeAction != "" && response.RuntimeAction != agentapi.RequestRuntimeActionRestartRequired &&
			response.RuntimeAction != agentapi.RequestRuntimeActionRetry {
			return nil, errors.New("Phase returned an invalid runtime action for an approved setup request")
		}
		// A new custom Connection that exports nothing is served by the
		// running session as soon as the proxy has its configuration. Any
		// other new grant changes the Agent's environment and is left to a
		// fresh session, as before.
		if len(response.Action) > 0 && !h.state.hasBindingTarget(response.GrantID, response.ConnectionID, response.CredentialID) {
			if _, err := h.state.refreshConfig(req.Context()); err != nil && !errors.Is(err, airuntime.ErrSessionReprovisionRequired) {
				h.handleConfigRefreshFailure(err)
				return nil, errors.Join(errApprovedRequestRefreshFailed, err)
			}
		}
		if h.state.hasBindingTarget(response.GrantID, response.ConnectionID, response.CredentialID) {
			response.RuntimeAction = agentapi.RequestRuntimeActionRetry
		} else {
			response.RuntimeAction = agentapi.RequestRuntimeActionRestartRequired
		}
	}
	if !strings.EqualFold(response.Status, "approved") && response.RuntimeAction != "" {
		return nil, errors.New("Phase returned a runtime action for an unresolved Agent request")
	}
	return response, nil
}

func sessionConfigHasTarget(config *agentapi.SessionConfig, grantID, connectionID, credentialID string) bool {
	if config == nil {
		return false
	}
	for _, connection := range config.Connections {
		if connection.GrantID == grantID && connection.ConnectionID == connectionID && connection.CredentialID == credentialID {
			return true
		}
	}
	return false
}

// applyRequestRuntimeAction runs only after the approved response has been
// encoded. A newly fulfilled credential changes Agent-visible decoys and
// provider environment, so the current engine cannot be mutated safely. A
// hook-owned supervisor drains that engine and opens a fresh backend session
// in the same daemon; foreground run/serve retain their restart-required error.
func (h *controlHandler) applyRequestRuntimeAction(response *agentapi.RequestResponse, forwardErr error) {
	if forwardErr != nil || response == nil ||
		response.RuntimeAction != agentapi.RequestRuntimeActionRestartRequired {
		return
	}
	h.state.fail(fmt.Errorf("%w: credential fulfillment changed the Agent process environment", airuntime.ErrSessionReprovisionRequired))
}

func validateRequestApprovalURL(response *agentapi.RequestResponse, requestID string, requirePending bool) error {
	if response == nil {
		return errors.New("Phase returned an invalid Agent approval URL")
	}
	if response.ApprovalURL == "" {
		if requirePending && strings.EqualFold(response.Status, "pending") {
			return errors.New("Phase returned a pending Agent request without an approval URL")
		}
		return nil
	}
	if !validApprovalURL(response.ApprovalURL, requestID, response.Kind) {
		return errors.New("Phase returned an invalid Agent approval URL")
	}
	return nil
}

func validApprovalURL(rawURL, requestID, requestKind string) bool {
	if rawURL == "" || rawURL != strings.TrimSpace(rawURL) || !controlIdentifier.MatchString(requestID) {
		return false
	}
	if !isSetupRequest(requestKind) && requestKind != "credential_update" && !isConnectionChangeRequest(requestKind) &&
		!isAccessChangeRequest(requestKind) && requestKind != string(sdkagents.RequestContextUpdate) {
		return false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed == nil {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if !parsed.IsAbs() || parsed.Opaque != "" || parsed.User != nil || parsed.Hostname() == "" ||
		parsed.Fragment != "" || parsed.ForceQuery || (scheme != "https" && scheme != "http") {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	// The authenticated backend constructs this from its canonical
	// ALLOWED_ORIGINS entry. That UI origin may intentionally differ from the
	// Agent API origin in split deployments, so enforce HTTPS rather than
	// incorrectly pinning the two origins together. Plain HTTP is dev-only.
	if strings.ContainsAny(host, "\\/%\r\n\t ") || (scheme == "http" && !explicitLoopbackHost(host)) {
		return false
	}
	segments := strings.Split(strings.TrimPrefix(parsed.EscapedPath(), "/"), "/")
	if len(segments) != 3 || segments[0] == "" || segments[1] != "agents" || segments[2] != "requests" {
		return false
	}
	organisation, err := url.PathUnescape(segments[0])
	if err != nil || strings.TrimSpace(organisation) == "" || strings.ContainsAny(organisation, "\r\n") {
		return false
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || len(query) < 1 || len(query) > 2 {
		return false
	}
	values, ok := query["request"]
	if !ok || len(values) != 1 || values[0] != requestID {
		return false
	}
	actions, hasAction := query["action"]
	if !hasAction {
		return len(query) == 1
	}
	return len(actions) == 1 && actions[0] == "setup"
}

func explicitLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.Unmap().IsLoopback()
}

func (h *controlHandler) handleConfigRefreshFailure(err error) {
	if errors.Is(err, errRefreshedConfigRejected) {
		h.state.fail(err)
		return
	}
	h.state.setUnhealthy()
}

func controlWait(req *http.Request) (time.Duration, error) {
	values, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return 0, err
	}
	if len(values) == 0 {
		return 0, nil
	}
	waits, ok := values["wait"]
	if len(values) != 1 || !ok || len(waits) != 1 || waits[0] == "" {
		return 0, errors.New("invalid wait query")
	}
	seconds, err := strconv.Atoi(waits[0])
	if err != nil || seconds < 0 || seconds > maxControlWaitSeconds {
		return 0, errors.New("invalid wait seconds")
	}
	return time.Duration(seconds) * time.Second, nil
}

func (h *controlHandler) revoke(w http.ResponseWriter, req *http.Request) {
	if req.ContentLength > 0 {
		writeControlError(w, http.StatusBadRequest, "unexpected_request_body", "Revoke does not accept a request body.", false)
		return
	}
	response, err := h.state.client.RevokeSession(req.Context(), h.state.sessionUID, h.state.currentBackendCredential())
	if err != nil {
		h.writeForward(w, nil, err)
		return
	}
	h.writeForward(w, response, nil)
	h.state.markRevoked()
	go func() {
		time.Sleep(10 * time.Millisecond)
		h.state.fail(errors.New("Agent session revoked through local control API"))
	}()
}

func (h *controlHandler) rotate(w http.ResponseWriter, req *http.Request) {
	if req.ContentLength > 0 {
		writeControlError(w, http.StatusBadRequest, "unexpected_request_body", "Rotate does not accept a request body.", false)
		return
	}
	response, err := h.state.client.RotateSessionCredential(req.Context(), h.state.sessionUID, h.state.currentBackendCredential())
	if err != nil {
		h.writeForward(w, nil, err)
		return
	}
	// Backend session credential #1 is proxy-only. Rotation updates the proxy's
	// credential without changing or revealing the process-local capability.
	h.state.setBackendCredential(response.SessionCredential)
	h.writeForward(w, map[string]any{
		"schemaVersion":    response.SchemaVersion,
		"sessionUid":       response.SessionUID,
		"expiresAt":        response.ExpiresAt,
		"configGeneration": response.ConfigGeneration,
		"rotated":          true,
	}, nil)
}

func controlJSONContentType(req *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func browserMutation(req *http.Request) bool {
	if strings.TrimSpace(req.Header.Get("Origin")) != "" || strings.TrimSpace(req.Header.Get("Referer")) != "" {
		return true
	}
	site := strings.ToLower(strings.TrimSpace(req.Header.Get("Sec-Fetch-Site")))
	return site != "" && site != "none"
}

func exactControlID(path, prefix, suffix string) (string, bool) {
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	identifier := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	return identifier, controlIdentifier.MatchString(identifier)
}

func decodeControlJSON(reader io.Reader, destination any) error {
	decoder := json.NewDecoder(io.LimitReader(reader, maxControlBodyBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("multiple JSON values")
	}
	return nil
}

func decodeOptionalEmptyJSONObject(reader io.Reader) error {
	if reader == nil {
		return nil
	}
	payload, err := io.ReadAll(io.LimitReader(reader, maxControlBodyBytes+1))
	if err != nil || len(payload) > maxControlBodyBytes {
		return errors.New("invalid request body")
	}
	payload = bytes.TrimSpace(payload)
	if len(payload) == 0 {
		return nil
	}
	var object map[string]json.RawMessage
	if err := decodeControlJSON(bytes.NewReader(payload), &object); err != nil || object == nil || len(object) != 0 {
		return errors.New("request body is not an empty JSON object")
	}
	return nil
}

func (h *controlHandler) writeForward(w http.ResponseWriter, response any, err error) {
	h.writeForwardStatus(w, response, http.StatusOK, err)
}

func (h *controlHandler) writeForwardStatus(w http.ResponseWriter, response any, statusCode int, err error) {
	if err != nil {
		var apiErr *agentapi.Error
		if errors.As(err, &apiErr) {
			writeControlError(w, apiErr.StatusCode, apiErr.Code, apiErr.Message, apiErr.Retryable)
			return
		}
		writeControlError(w, http.StatusBadGateway, "agent_control_forward_failed", "The Phase control plane could not complete the request.", true)
		return
	}
	if statusCode < 200 || statusCode >= 300 {
		statusCode = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(response)
}

func writeControlError(w http.ResponseWriter, status int, code, message string, retryable bool) {
	if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
		"code": code, "message": message, "retryable": retryable, "details": map[string]any{},
	}})
}

func isSetupRequest(kind string) bool { return kind == "setup" }

// isConnectionChangeRequest covers the kinds that change a custom Connection
// itself rather than its secret.
func isConnectionChangeRequest(kind string) bool {
	return kind == string(sdkagents.RequestConnectionUpdate) || kind == string(sdkagents.RequestConnectionRemoval)
}

// isAccessChangeRequest covers a temporary allow and a renewal of
// time-limited access.
func isAccessChangeRequest(kind string) bool {
	return kind == string(sdkagents.RequestAccessChange)
}

func (h *controlHandler) listRequests(w http.ResponseWriter, req *http.Request) {
	response, err := h.state.client.ListPendingRequests(req.Context(), h.state.currentBackendCredential())
	if err == nil {
		if response == nil || response.SchemaVersion != agentapi.SchemaVersion {
			writeControlError(w, http.StatusBadGateway, "invalid_request_list", "The request list is invalid.", false)
			return
		}
		for i := range response.Requests {
			item := &response.Requests[i]
			if !controlIdentifier.MatchString(item.ID) || item.Status != "pending" || validateRequestApprovalURL(item, item.ID, true) != nil {
				writeControlError(w, http.StatusBadGateway, "invalid_request_list", "The request list is invalid.", false)
				return
			}
			item.PollURL = phaseproxy.ControlURL + "/v1/requests/" + item.ID
		}
	}
	h.writeForward(w, response, err)
}

func (h *controlHandler) cancelRequest(w http.ResponseWriter, req *http.Request, id string) {
	if !controlIdentifier.MatchString(id) || decodeOptionalEmptyJSONObject(req.Body) != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_control_request", "Cancellation accepts an empty object and a request ID.", false)
		return
	}
	response, err := h.state.client.CancelRequest(req.Context(), id, h.state.currentBackendCredential())
	if err == nil {
		if response == nil || response.ID != id {
			writeControlError(w, http.StatusBadGateway, "invalid_control_response", "The cancellation result is invalid.", false)
			return
		}
		response, err = h.finishRequestWithin(req, response, nil, false)
	}
	h.screenResolutionNote(response)
	h.writeForward(w, response, err)
	h.applyRequestRuntimeAction(response, err)
}
