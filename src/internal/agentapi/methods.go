package agentapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	sdkagents "github.com/phasehq/cli/internal/agentsdk"
)

// Identity resolves non-secret display metadata for an Agent token without
// fetching a config or provisioning any provider credentials.
func (c *Client) Identity(ctx context.Context) (*AgentIdentity, error) {
	if c.tokenType != TokenAgent {
		return nil, errors.New("token is not a Phase Agent token")
	}
	var response AgentIdentity
	if err := c.do(ctx, http.MethodGet, c.endpoint("identity"), nil, &response); err != nil {
		return nil, err
	}
	if response.SchemaVersion != SchemaVersion || response.PrincipalType != "agent" ||
		response.Agent.ID == "" || response.Agent.Name == "" ||
		response.Workflow.ID == "" || response.Workflow.Name == "" ||
		response.Organization.ID == "" || response.Organization.Name == "" {
		return nil, errors.New("Agent identity response is incomplete")
	}
	return &response, nil
}

// prepared fills in the envelope's schema version and refuses one the Console
// would: a person's login must name its Workflow.
func (c *Client) prepared(envelope RuntimeEnvelope) (RuntimeEnvelope, error) {
	if envelope.SchemaVersion == 0 {
		envelope.SchemaVersion = SchemaVersion
	}
	if c.tokenType != TokenAgent && envelope.WorkflowID == "" {
		return envelope, errors.New("workflowId is required for User and Service Account authentication")
	}
	return envelope, nil
}

// FetchConfig asks the Console for the Workflow's configuration as it is now.
// It is the one call a proxy makes when it starts and on every refresh; the
// Console keeps nothing for the run the envelope names. The answer must echo
// that run.
func (c *Client) FetchConfig(ctx context.Context, envelope RuntimeEnvelope) (*RuntimeConfig, error) {
	envelope, err := c.prepared(envelope)
	if err != nil {
		return nil, err
	}
	if envelope.Run == "" {
		return nil, errors.New("a run label is required to fetch the Agent config")
	}
	var response RuntimeConfig
	if err := c.do(ctx, http.MethodPost, c.endpoint("runtime", "config"), envelope, &response); err != nil {
		return nil, err
	}
	if response.Run != envelope.Run {
		return nil, errors.New("Phase returned the Agent config of another run")
	}
	c.prepareMaterial(&response)
	return &response, nil
}

// Context reads the Workflow's context, or with a service type the context
// for that one service.
func (c *Client) Context(ctx context.Context, envelope RuntimeEnvelope, serviceType string) (*ContextResponse, error) {
	envelope, err := c.prepared(envelope)
	if err != nil {
		return nil, err
	}
	serviceType = strings.ToLower(strings.TrimSpace(serviceType))
	request := struct {
		RuntimeEnvelope
		ServiceType string `json:"serviceType,omitempty"`
	}{envelope, serviceType}
	var response ContextResponse
	if err := c.do(ctx, http.MethodPost, c.endpoint("runtime", "context"), request, &response); err != nil {
		return nil, err
	}
	// An unscoped answer that names a service is the caller's to refuse.
	if serviceType != "" && response.ServiceType != serviceType {
		return nil, errors.New("Agent context response serviceType does not match the request")
	}
	return &response, nil
}

func (c *Client) Capabilities(ctx context.Context, envelope RuntimeEnvelope) (*CapabilitiesResponse, error) {
	envelope, err := c.prepared(envelope)
	if err != nil {
		return nil, err
	}
	var response CapabilitiesResponse
	if err := c.do(ctx, http.MethodPost, c.endpoint("runtime", "capabilities"), envelope, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// Registry reads the Console's Agent registry. It is catalog data: no grant
// or organisation data.
func (c *Client) Registry(ctx context.Context) (*RegistryResponse, error) {
	var response RegistryResponse
	if err := c.do(ctx, http.MethodGet, c.endpoint("registry"), nil, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// ShipEvents sends one batch of events recorded by the run the envelope names.
func (c *Client) ShipEvents(ctx context.Context, envelope RuntimeEnvelope, batch EventBatch) (*EventBatchResponse, error) {
	envelope, err := c.prepared(envelope)
	if err != nil {
		return nil, err
	}
	if envelope.Run == "" {
		return nil, errors.New("a run label is required to send Agent events")
	}
	request := struct {
		RuntimeEnvelope
		EventBatch
	}{envelope, batch}
	var response EventBatchResponse
	if err := c.do(ctx, http.MethodPost, c.endpoint("runtime", "events"), request, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// requests is the shared client the request calls go through. The caller of
// each is the token alone.
func (c *Client) requests() (*sdkagents.Client, error) {
	if c.requestClient == nil {
		return nil, errors.New("the Agent request client is unavailable")
	}
	return c.requestClient, nil
}

// CreateRequest asks a member for something on behalf of the Workflow. A
// person's login names it with workflowID; an Agent token leaves it empty.
func (c *Client) CreateRequest(ctx context.Context, workflowID string, request CreateRequestRequest) (*RequestResponse, error) {
	response, _, err := c.CreateRequestWithStatus(ctx, workflowID, request)
	return response, err
}

// CreateRequestWithStatus preserves the Console's success status for the
// proxy control forwarding: 201 means a request was created, while 200 can mean a
// deduplicated request or denial cooldown response.
func (c *Client) CreateRequestWithStatus(ctx context.Context, workflowID string, request CreateRequestRequest) (*RequestResponse, int, error) {
	requests, err := c.requests()
	if err != nil {
		return nil, 0, err
	}
	if request.SchemaVersion == 0 {
		request.SchemaVersion = SchemaVersion
	}
	response, statusCode, err := requests.CreateRequestWithStatus(ctx, sdkagents.CreateRequestInput{
		SchemaVersion:      request.SchemaVersion,
		WorkflowID:         workflowID,
		Kind:               sdkagents.RequestKind(request.Kind),
		Title:              request.Title,
		Action:             request.Action,
		DurationSeconds:    request.DurationSeconds,
		ConnectionID:       request.ConnectionID,
		CredentialID:       request.CredentialID,
		CredentialProvider: request.CredentialProvider,
		CredentialName:     request.CredentialName,
		ServiceType:        request.ServiceType,
		Markdown:           request.Markdown,
		DedupKey:           request.DedupKey,
		RelatedRequestID:   request.RelatedRequestID,
	})
	if err != nil {
		return nil, statusCode, mapSDKError(err)
	}
	return requestResponseFromSDK(response), statusCode, nil
}

// PollRequest reads one request by its ID. Its Workflow is the request's own.
func (c *Client) PollRequest(ctx context.Context, requestID string) (*RequestResponse, error) {
	requests, err := c.requests()
	if err != nil {
		return nil, err
	}
	response, err := requests.PollRequest(ctx, requestID)
	if err != nil {
		return nil, mapSDKError(err)
	}
	return requestResponseFromSDK(response), nil
}

func requestResponseFromSDK(response *sdkagents.AgentRequest) *RequestResponse {
	if response == nil {
		return nil
	}
	converted := &RequestResponse{
		SchemaVersion: response.SchemaVersion,
		Revision:      response.Revision, WorkflowID: response.WorkflowID,
		Progress: response.Progress, Resolution: response.Resolution, RelatedRequestID: response.RelatedRequestID,
		ID:                 response.ID,
		ApprovalURL:        response.ApprovalURL,
		Status:             string(response.Status),
		Kind:               string(response.Kind),
		Title:              response.Title,
		Action:             response.Action,
		CredentialProvider: response.CredentialProvider,
		CredentialName:     response.CredentialName,
		ServiceType:        response.ServiceType,
		CredentialID:       response.CredentialID,
		ConnectionID:       response.ConnectionID,
		GrantID:            response.GrantID,
		RuntimeAction:      RequestRuntimeAction(response.RuntimeAction),
		Markdown:           response.Markdown,
		Cooldown:           response.Cooldown,
		ResolutionNote:     response.ResolutionNote,
		ResolvedAt:         response.ResolvedAt,
		RequestExpiresAt:   response.RequestExpiresAt,
	}
	return converted
}

func mapSDKError(err error) error {
	if err == nil || errors.Is(err, ErrConsoleWithoutAgents) {
		return err
	}
	var apiErr *sdkagents.APIError
	if errors.As(err, &apiErr) {
		return &Error{
			Code:       safeErrorText(apiErr.Code, 128),
			Message:    safeErrorText(apiErr.Message, 512),
			StatusCode: apiErr.StatusCode,
			Retryable:  apiErr.Retryable,
			RetryAfter: apiErr.RetryAfter,
			RequestID:  safeErrorText(apiErr.RequestID, 256),
		}
	}
	var tooLarge *sdkagents.ResponseTooLargeError
	if errors.As(err, &tooLarge) {
		return errors.New("Agent response exceeds the allowed limit")
	}
	// SDK construction/validation/transport errors never include response
	// bodies. Still redact credential-shaped strings before they cross the
	// proxy forwarding error boundary.
	return errors.New(safeErrorText(strings.TrimSpace(err.Error()), 512))
}

// ListPendingRequests lists the Workflow's pending requests. A person's login
// names the Workflow with workflowID; an Agent token leaves it empty.
func (c *Client) ListPendingRequests(ctx context.Context, workflowID string) (*ListRequestsResponse, error) {
	requests, err := c.requests()
	if err != nil {
		return nil, err
	}
	response, err := requests.ListPendingRequests(ctx, workflowID)
	if err != nil {
		return nil, mapSDKError(err)
	}
	result := &ListRequestsResponse{SchemaVersion: response.SchemaVersion, Requests: make([]RequestResponse, 0, len(response.Requests))}
	for i := range response.Requests {
		result.Requests = append(result.Requests, *requestResponseFromSDK(&response.Requests[i]))
	}
	return result, nil
}

// CancelRequest cancels one pending request by its ID. Its Workflow is the
// request's own.
func (c *Client) CancelRequest(ctx context.Context, id string) (*RequestResponse, error) {
	requests, err := c.requests()
	if err != nil {
		return nil, err
	}
	response, err := requests.CancelRequest(ctx, id)
	if err != nil {
		return nil, mapSDKError(err)
	}
	return requestResponseFromSDK(response), nil
}
