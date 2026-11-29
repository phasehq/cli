package agentsdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/phasehq/golang-sdk/v2/phase/network"
)

const (
	apiPathPrefix          = "/v1/agents"
	camelCaseHeader        = "X-Use-Camel-Case"
	maxResponseBytes int64 = 8 << 20
)

type ClientConfig struct {
	// BaseURL is the Phase API origin, optionally with a deployment base path.
	// The client appends /v1/agents/... to it.
	BaseURL        string
	HTTPClient     *http.Client
	Authentication Authentication
	// UserAgent overrides the SDK-wide user agent. When empty, the client uses
	// network.GetUserAgent so callers share the same SDK or CLI identity.
	UserAgent string
}

// Client is a context-aware Agent runtime API client. Every call is
// authenticated by the durable Authorization header alone. It never follows
// HTTP redirects, so that header is never forwarded to another URL.
type Client struct {
	baseURL        string
	httpClient     *http.Client
	authentication Authentication
	userAgent      string
}

func NewClient(config ClientConfig) (*Client, error) {
	baseURL, err := normalizeBaseURL(config.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := validateAuthentication(config.Authentication); err != nil {
		return nil, err
	}

	provided := config.HTTPClient
	if provided == nil {
		provided = &http.Client{Timeout: 30 * time.Second}
	}
	client := *provided
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	userAgent := config.UserAgent
	if userAgent == "" {
		userAgent = network.GetUserAgent()
	}

	return &Client{
		baseURL:        baseURL,
		httpClient:     &client,
		authentication: config.Authentication,
		userAgent:      userAgent,
	}, nil
}

func (c *Client) String() string {
	if c == nil {
		return "Client<nil>"
	}
	return fmt.Sprintf("Client{BaseURL:%q Authentication:%s}", c.baseURL, c.authentication.String())
}
func (c *Client) GoString() string { return c.String() }
func (c *Client) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, c.String())
}

func normalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("agents: base URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("agents: invalid base URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("agents: base URL scheme must be http or https")
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("agents: base URL host is required")
	}
	if parsed.User != nil {
		return "", fmt.Errorf("agents: base URL must not contain user info")
	}
	if parsed.Scheme == "http" && !isLoopbackHostname(parsed.Hostname()) {
		return "", fmt.Errorf("agents: HTTP base URLs are allowed only on loopback")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("agents: base URL must not contain a query or fragment")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func isLoopbackHostname(hostname string) bool {
	if strings.EqualFold(hostname, "localhost") {
		return true
	}
	ip := net.ParseIP(hostname)
	return ip != nil && ip.IsLoopback()
}

func validateAuthentication(authentication Authentication) error {
	switch authentication.Type {
	case AuthenticationAgent, AuthenticationUser, AuthenticationServiceAccount:
	default:
		return fmt.Errorf("agents: unsupported authentication type %q", authentication.Type)
	}
	return validateCredential("durable Phase token", authentication.Token)
}

func validateCredential(name string, credential SensitiveString) error {
	value := credential.Reveal()
	if value == "" {
		return fmt.Errorf("agents: %s is required", name)
	}
	if strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return fmt.Errorf("agents: %s contains whitespace or control characters", name)
	}
	return nil
}

// validRunLabel mirrors the Console's rule for the run label: 8 to 128
// URL-safe characters.
func validRunLabel(run string) bool {
	if len(run) < 8 || len(run) > 128 {
		return false
	}
	for _, character := range run {
		if (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || character == '-' || character == '_' {
			continue
		}
		return false
	}
	return true
}

// prepareEnvelope fills in the schema version and checks what the Console
// would refuse. The run label is required where requireRun says so.
func prepareEnvelope(envelope RuntimeEnvelope, requireRun bool) (RuntimeEnvelope, error) {
	if envelope.SchemaVersion == 0 {
		envelope.SchemaVersion = CurrentSchemaVersion
	}
	if len(envelope.HarnessLabel) > 128 {
		return envelope, fmt.Errorf("agents: harness label must be at most 128 characters")
	}
	if (envelope.Run != "" || requireRun) && !validRunLabel(envelope.Run) {
		return envelope, fmt.Errorf("agents: run must be 8 to 128 URL-safe characters")
	}
	return envelope, nil
}

// RuntimeConfig fetches the Workflow's configuration as it is now. A proxy
// calls it when it starts and on every refresh, with the run label it made
// for that start; the Console keeps nothing for the run.
func (c *Client) RuntimeConfig(ctx context.Context, envelope RuntimeEnvelope) (*RuntimeConfigResponse, error) {
	envelope, err := prepareEnvelope(envelope, true)
	if err != nil {
		return nil, err
	}
	var output RuntimeConfigResponse
	if err := c.doJSON(ctx, http.MethodPost, "/runtime/config/", envelope, &output, http.StatusOK); err != nil {
		return nil, err
	}
	if output.Run != envelope.Run {
		return nil, fmt.Errorf("agents: config response is for another run")
	}
	return &output, nil
}

// runtimeContextRequest is the envelope with the optional service scope.
type runtimeContextRequest struct {
	RuntimeEnvelope
	ServiceType string `json:"serviceType,omitempty"`
}

// Context fetches the advisory, non-authoritative context of the Workflow.
func (c *Client) Context(ctx context.Context, envelope RuntimeEnvelope) (*ContextResponse, error) {
	envelope, err := prepareEnvelope(envelope, false)
	if err != nil {
		return nil, err
	}
	var output ContextResponse
	if err := c.doJSON(ctx, http.MethodPost, "/runtime/context/", runtimeContextRequest{RuntimeEnvelope: envelope}, &output, http.StatusOK); err != nil {
		return nil, err
	}
	return &output, nil
}

// ContextForService fetches advisory context scoped to one dynamically
// discovered service. An empty service type is rejected; use Context for the
// unscoped response.
func (c *Client) ContextForService(ctx context.Context, envelope RuntimeEnvelope, serviceType string) (*ContextResponse, error) {
	envelope, err := prepareEnvelope(envelope, false)
	if err != nil {
		return nil, err
	}
	serviceType = strings.TrimSpace(serviceType)
	if !validRequestServiceType(serviceType) {
		return nil, fmt.Errorf("agents: service type must contain 1-64 letters, digits, dots, underscores, or hyphens")
	}
	serviceType = strings.ToLower(serviceType)
	var output ContextResponse
	body := runtimeContextRequest{RuntimeEnvelope: envelope, ServiceType: serviceType}
	if err := c.doJSON(ctx, http.MethodPost, "/runtime/context/", body, &output, http.StatusOK); err != nil {
		return nil, err
	}
	if output.ServiceType != serviceType {
		return nil, fmt.Errorf("agents: context response service type does not match the request")
	}
	return &output, nil
}

// Capabilities returns credential-free, registry-derived hints describing the
// services Phase can manage. Selecting managed execution remains explicit.
func (c *Client) Capabilities(ctx context.Context, envelope RuntimeEnvelope) (*CapabilitiesResponse, error) {
	envelope, err := prepareEnvelope(envelope, false)
	if err != nil {
		return nil, err
	}
	var output CapabilitiesResponse
	if err := c.doJSON(ctx, http.MethodPost, "/runtime/capabilities/", envelope, &output, http.StatusOK); err != nil {
		return nil, err
	}
	return &output, nil
}

// CreateRequest asks a member for something. The caller is the token alone;
// input.WorkflowID names the Workflow, which a User or Service Account must
// give and an Agent token may leave out.
func (c *Client) CreateRequest(ctx context.Context, input CreateRequestInput) (*AgentRequest, error) {
	response, _, err := c.CreateRequestWithStatus(ctx, input)
	return response, err
}

// CreateRequestWithStatus preserves the successful HTTP status so callers can
// distinguish a newly-created request (201) from a deduplicated or cooldown
// response (200) without duplicating the Agent API transport.
func (c *Client) CreateRequestWithStatus(ctx context.Context, input CreateRequestInput) (*AgentRequest, int, error) {
	if !ValidRequestTitle(input.Title) {
		return nil, 0, fmt.Errorf("agents: request title must be at most 120 characters of plain text")
	}
	if !ValidRequestDuration(input.Kind, input.DurationSeconds) {
		return nil, 0, fmt.Errorf("agents: durationSeconds must be a positive number of seconds on a request that ends in access")
	}
	if input.Action = NormalizeRequestAction(input.Action); input.Action != nil {
		if err := validateActionRequestInput(input); err != nil {
			return nil, 0, err
		}
		return c.postRequest(ctx, input)
	}
	if input.Kind != RequestSetup && input.Kind != RequestCredentialUpdate {
		return nil, 0, fmt.Errorf("agents: request kind must be setup or credential_update")
	}
	if strings.TrimSpace(input.Markdown) == "" {
		return nil, 0, fmt.Errorf("agents: request justification is required")
	}
	if !validRequestServiceType(input.CredentialProvider) {
		return nil, 0, fmt.Errorf("agents: credential provider must contain 1-64 letters, digits, dots, underscores, or hyphens")
	}
	if input.CredentialName == "" || input.CredentialName != strings.TrimSpace(input.CredentialName) || len(input.CredentialName) > 64 {
		return nil, 0, fmt.Errorf("agents: credential name must contain 1-64 non-padding characters")
	}
	switch input.Kind {
	case RequestSetup:
		if input.ConnectionID != "" || input.CredentialID != "" {
			return nil, 0, fmt.Errorf("agents: connection and credential IDs are not valid for a setup request")
		}
		if !validRequestServiceType(input.ServiceType) {
			return nil, 0, fmt.Errorf("agents: service type is required for a setup request")
		}
	case RequestCredentialUpdate:
		if strings.TrimSpace(input.ConnectionID) == "" || strings.TrimSpace(input.CredentialID) == "" {
			return nil, 0, fmt.Errorf("agents: connection and credential IDs are required for a credential update request")
		}
		if input.ServiceType != "" {
			return nil, 0, fmt.Errorf("agents: service type is valid only for a setup request")
		}
	}
	return c.postRequest(ctx, input)
}

func (c *Client) postRequest(ctx context.Context, input CreateRequestInput) (*AgentRequest, int, error) {
	if input.SchemaVersion == 0 {
		input.SchemaVersion = CurrentSchemaVersion
	}
	var output AgentRequest
	path := "/requests/"
	statusCode, err := c.doJSONWithStatus(ctx, http.MethodPost, path, input, &output, http.StatusOK, http.StatusCreated, http.StatusAccepted)
	if err != nil {
		return nil, statusCode, err
	}
	return &output, statusCode, nil
}

// validateActionRequestInput covers a request that carries an action. The
// action names its own target and is what the member reviews, so the
// justification and the packaged-service members are optional; the latter
// keep their usual limits when present.
func validateActionRequestInput(input CreateRequestInput) error {
	if err := ValidateRequestAction(input.Kind, input.Action); err != nil {
		return err
	}
	if input.CredentialProvider != "" && !validRequestServiceType(input.CredentialProvider) {
		return fmt.Errorf("agents: credential provider must contain 1-64 letters, digits, dots, underscores, or hyphens")
	}
	if input.CredentialName != strings.TrimSpace(input.CredentialName) || len(input.CredentialName) > 64 {
		return fmt.Errorf("agents: credential name must contain at most 64 non-padding characters")
	}
	if input.ServiceType != "" && !validRequestServiceType(input.ServiceType) {
		return fmt.Errorf("agents: service type must contain 1-64 letters, digits, dots, underscores, or hyphens")
	}
	return nil
}

func validRequestServiceType(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character >= 'A' && character <= 'Z') ||
			(character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

// PollRequest reads one request by its ID. Its Workflow is the request's own,
// and the Console checks that the caller may act on it.
func (c *Client) PollRequest(ctx context.Context, requestID string) (*AgentRequest, error) {
	if requestID == "" {
		return nil, fmt.Errorf("agents: request ID is required")
	}
	var output AgentRequest
	path := "/requests/" + url.PathEscape(requestID) + "/"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &output, http.StatusOK); err != nil {
		return nil, err
	}
	return &output, nil
}

// ListPendingRequests returns resumable pending requests visible to the
// authenticated Workflow. An empty workflowID lets an Agent token select its
// own Workflow; User and Service Account callers supply the intended Workflow.
// It neither acquires source material nor changes any request's state.
func (c *Client) ListPendingRequests(ctx context.Context, workflowID string) (*ListRequestsResponse, error) {
	path := "/requests/"
	if workflowID != "" {
		query := url.Values{"workflowId": []string{workflowID}}
		path += "?" + query.Encode()
	}
	var output ListRequestsResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &output, http.StatusOK); err != nil {
		return nil, err
	}
	return &output, nil
}

// CancelRequest explicitly cancels a pending request. Cancellation is
// idempotent at the server; cancellation racing fulfillment returns the
// server's single recorded outcome. Cancelling a poll alone never calls this.
func (c *Client) CancelRequest(ctx context.Context, requestID string) (*AgentRequest, error) {
	if strings.TrimSpace(requestID) == "" {
		return nil, fmt.Errorf("agents: request ID is required")
	}
	var output AgentRequest
	path := "/requests/" + url.PathEscape(requestID) + "/cancel/"
	if err := c.doJSON(ctx, http.MethodPost, path, struct{}{}, &output, http.StatusOK); err != nil {
		return nil, err
	}
	return &output, nil
}

// runtimeEventsRequest is the envelope with one batch of events.
type runtimeEventsRequest struct {
	RuntimeEnvelope
	BatchID string       `json:"batchId"`
	Events  []AgentEvent `json:"events"`
}

// ShipEvents sends one batch of events for the run the envelope names.
func (c *Client) ShipEvents(ctx context.Context, envelope RuntimeEnvelope, batch EventBatch) (*ShipEventsResponse, error) {
	envelope, err := prepareEnvelope(envelope, true)
	if err != nil {
		return nil, err
	}
	var output ShipEventsResponse
	body := runtimeEventsRequest{RuntimeEnvelope: envelope, BatchID: batch.BatchID, Events: batch.Events}
	if err := c.doJSON(ctx, http.MethodPost, "/runtime/events/", body, &output, http.StatusOK, http.StatusAccepted, http.StatusNoContent); err != nil {
		return nil, err
	}
	return &output, nil
}

func (c *Client) doJSON(
	ctx context.Context,
	method string,
	path string,
	input interface{},
	output interface{},
	acceptedStatuses ...int,
) error {
	_, err := c.doJSONWithStatus(ctx, method, path, input, output, acceptedStatuses...)
	return err
}

func (c *Client) doJSONWithStatus(
	ctx context.Context,
	method string,
	path string,
	input interface{},
	output interface{},
	acceptedStatuses ...int,
) (int, error) {
	if c == nil {
		return 0, fmt.Errorf("agents: nil client")
	}
	if ctx == nil {
		return 0, fmt.Errorf("agents: context is required")
	}

	var payload []byte
	var err error
	if input != nil {
		payload, err = json.Marshal(input)
		if err != nil {
			return 0, fmt.Errorf("agents: encode request: %w", err)
		}
		defer zeroBytes(payload)
	}

	requestURL := c.baseURL + apiPathPrefix + path
	req, err := http.NewRequestWithContext(ctx, method, requestURL, bytes.NewReader(payload))
	if err != nil {
		return 0, fmt.Errorf("agents: create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set(camelCaseHeader, "true")
	req.Header.Set("Authorization", "Bearer "+string(c.authentication.Type)+" "+c.authentication.Token.Reveal())
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("agents: perform request: %w", err)
	}
	defer resp.Body.Close()

	body, err := readResponseBody(resp.Body)
	if err != nil {
		return resp.StatusCode, err
	}
	defer zeroBytes(body)

	if !slices.Contains(acceptedStatuses, resp.StatusCode) {
		return resp.StatusCode, decodeAPIError(resp, body)
	}
	if output == nil || len(bytes.TrimSpace(body)) == 0 {
		return resp.StatusCode, nil
	}
	if err := json.Unmarshal(body, output); err != nil {
		return resp.StatusCode, fmt.Errorf("agents: decode response: %w", err)
	}
	return resp.StatusCode, nil
}

func readResponseBody(reader io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("agents: read response: %w", err)
	}
	if int64(len(body)) > maxResponseBytes {
		zeroBytes(body)
		return nil, &ResponseTooLargeError{Limit: maxResponseBytes}
	}
	return body, nil
}

func decodeAPIError(response *http.Response, body []byte) error {
	payload := ErrorPayload{}
	var envelope ErrorResponse
	if len(body) > 0 && json.Unmarshal(body, &envelope) == nil {
		payload = envelope.Error
	}
	message := payload.Message
	if message == "" {
		message = http.StatusText(response.StatusCode)
	}
	return &APIError{
		StatusCode: response.StatusCode,
		Code:       payload.Code,
		Message:    message,
		Retryable:  payload.Retryable,
		Details:    payload.Details,
		RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"), time.Now()),
		RequestID:  response.Header.Get("X-Request-ID"),
	}
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	when, err := http.ParseTime(value)
	if err != nil || !when.After(now) {
		return 0
	}
	return when.Sub(now)
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
