// Package agentsdk provides the typed client and wire types for the Phase AI
// Agents runtime API. It is intentionally independent from phase.New: Agent,
// User, and Service Account bearer credentials can all use this package.
package agentsdk

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
)

const (
	// CurrentSchemaVersion is the latest Agent runtime contract understood by
	// this SDK release.
	CurrentSchemaVersion = 1
	redactedValue        = "[REDACTED]"
)

// SensitiveString is reveal-once or live credential material. Formatting it
// through fmt always redacts the value; JSON encoding remains available for
// the API transport.
type SensitiveString string

// Reveal returns the underlying value for the narrow point where a caller must
// install or transmit it.
func (s SensitiveString) Reveal() string { return string(s) }

func (s SensitiveString) String() string   { return redactedValue }
func (s SensitiveString) GoString() string { return redactedValue }
func (s SensitiveString) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedValue)
}

// AuthenticationType is the principal name used in Phase's bearer scheme.
type AuthenticationType string

const (
	AuthenticationAgent          AuthenticationType = "Agent"
	AuthenticationUser           AuthenticationType = "User"
	AuthenticationServiceAccount AuthenticationType = "ServiceAccount"
)

// Authentication carries the durable Phase credential used by the proxy.
// Token is the lookup token value, not a preformatted Authorization header.
type Authentication struct {
	Type  AuthenticationType
	Token SensitiveString
}

func AgentAuthentication(token string) Authentication {
	return Authentication{Type: AuthenticationAgent, Token: SensitiveString(token)}
}

func UserAuthentication(token string) Authentication {
	return Authentication{Type: AuthenticationUser, Token: SensitiveString(token)}
}

func ServiceAccountAuthentication(token string) Authentication {
	return Authentication{Type: AuthenticationServiceAccount, Token: SensitiveString(token)}
}

// AuthenticationFromPhaseToken extracts the bearer lookup value from a full
// Agent, Personal Access, or Service Account token without involving phase.New
// or the secrets client. All three carry key shares; Agent and Personal Access
// Tokens use v1, and Service Account tokens use v2.
func AuthenticationFromPhaseToken(token string) (Authentication, error) {
	parts := strings.Split(token, ":")
	if len(parts) < 2 {
		return Authentication{}, fmt.Errorf("agents: invalid Phase token")
	}
	switch parts[0] {
	case "pss_agent":
		if parts[1] != "v1" {
			return Authentication{}, fmt.Errorf("agents: invalid Agent token version")
		}
		if !validKeyShareToken(parts) {
			return Authentication{}, fmt.Errorf("agents: invalid Phase token")
		}
		return AgentAuthentication(parts[2]), nil
	case "pss_user":
		if parts[1] != "v1" {
			return Authentication{}, fmt.Errorf("agents: invalid Personal Access Token version")
		}
		if !validKeyShareToken(parts) {
			return Authentication{}, fmt.Errorf("agents: invalid Phase token")
		}
		return UserAuthentication(parts[2]), nil
	case "pss_service":
		if parts[1] != "v2" {
			return Authentication{}, fmt.Errorf("agents: invalid Service Account token version")
		}
		if !validKeyShareToken(parts) {
			return Authentication{}, fmt.Errorf("agents: invalid Phase token")
		}
		return ServiceAccountAuthentication(parts[2]), nil
	default:
		return Authentication{}, fmt.Errorf("agents: unsupported Phase token type")
	}
}

func validKeyShareToken(parts []string) bool {
	if len(parts) != 6 {
		return false
	}
	for _, part := range parts[2:] {
		if !isHex64(part) {
			return false
		}
	}
	return true
}

func isHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func (a Authentication) String() string {
	return fmt.Sprintf("Authentication{Type:%s Token:%s}", a.Type, redactedValue)
}
func (a Authentication) GoString() string { return a.String() }
func (a Authentication) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, a.String())
}

// ClientFeature names an optional runtime capability a client advertises with
// every runtime call. The Console refuses a config whose granted Connections
// need a feature the client did not list.
type ClientFeature string

const (
	// FeatureInjectionList: the client applies a Connection's injections list.
	FeatureInjectionList ClientFeature = "injection_list"
	// FeatureWhenAbsent: the client honours whenAbsent on an injection.
	FeatureWhenAbsent ClientFeature = "when_absent"
	// FeatureSealedMaterial: the client holds an Agent token it can rebuild the
	// Agent key from, so it can open sealedMaterial itself.
	FeatureSealedMaterial ClientFeature = "sealed_material"
	// FeatureAccessPolicy: the client enforces a Connection's access policy
	// (allow, ask, block) and its time limit before it uses the credential.
	FeatureAccessPolicy ClientFeature = "access_policy"
	// FeatureProviderRules: the client takes a Connection's credential
	// environment and secret guard from the config payload.
	FeatureProviderRules ClientFeature = "provider_rules"
)

// RuntimeOrganisation is the organisation a config belongs to.
type RuntimeOrganisation struct {
	ID string `json:"id"`
}

// RuntimePrincipal is who asked for a config: Type is "agent" or "user", and
// ID the Agent's id or the organisation member's.
type RuntimePrincipal struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// RuntimeLeakProtection is what an Agent's settings in the Console say the
// proxy looks for in model traffic. Values stored in Phase are looked for
// whatever it says; CredentialFormats adds the known credential formats.
type RuntimeLeakProtection struct {
	CredentialFormats bool `json:"credentialFormats"`
}

// PolicyEffect is what an access policy decides for a call.
type PolicyEffect string

const (
	PolicyAllow PolicyEffect = "allow"
	PolicyAsk   PolicyEffect = "ask"
	PolicyBlock PolicyEffect = "block"
)

// OperationClass groups calls by what they do. An HTTP call's class is its
// method's; credential_minting belongs to the secret guard and never appears
// in a stored policy.
type OperationClass string

const (
	ClassRead              OperationClass = "read"
	ClassCreate            OperationClass = "create"
	ClassUpdate            OperationClass = "update"
	ClassDelete            OperationClass = "delete"
	ClassCredentialMinting OperationClass = "credential_minting"
)

// ClientMatcherKind identifies a safe, exact client-discovery hint. Matchers
// are advisory metadata for choosing whether Phase can help with an operation;
// they never authorize or transparently reroute a process.
type ClientMatcherKind string

const (
	// ClientMatcherSchemaVersion versions the exact-match vocabulary
	// independently from the surrounding Agent runtime API.
	ClientMatcherSchemaVersion = 1

	ClientMatcherExecutable ClientMatcherKind = "executable"
	ClientMatcherURIScheme  ClientMatcherKind = "uri_scheme"
	maxClientMatcherLength                    = 64
)

// ClientMatcher contains exact, lower-case values supplied by the versioned
// service registry. Regex and shell fragments are intentionally unsupported.
type ClientMatcher struct {
	Kind   ClientMatcherKind `json:"kind"`
	Values []string          `json:"values"`
}

// Validate rejects executable paths, regex, shell fragments, and non-canonical
// URI schemes. Matching remains a deliberately small exact-value contract.
func (m ClientMatcher) Validate() error {
	if len(m.Values) == 0 {
		return fmt.Errorf("agents: client matcher values are required")
	}
	seen := make(map[string]struct{}, len(m.Values))
	for _, value := range m.Values {
		if value == "" || value != strings.ToLower(value) {
			return fmt.Errorf("agents: client matcher values must be canonical lower-case tokens")
		}
		valid := false
		switch m.Kind {
		case ClientMatcherExecutable:
			valid = validExecutableMatcher(value)
		case ClientMatcherURIScheme:
			valid = validURISchemeMatcher(value)
		default:
			return fmt.Errorf("agents: unsupported client matcher kind")
		}
		if !valid {
			return fmt.Errorf("agents: invalid client matcher value")
		}
		if _, duplicate := seen[value]; duplicate {
			return fmt.Errorf("agents: duplicate client matcher value")
		}
		seen[value] = struct{}{}
	}
	return nil
}

func validExecutableMatcher(value string) bool {
	if len(value) == 0 || len(value) > maxClientMatcherLength || strings.HasSuffix(value, ".exe") {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			(index > 0 && strings.ContainsRune("._+-", character)) {
			continue
		}
		return false
	}
	return true
}

func validURISchemeMatcher(value string) bool {
	if len(value) == 0 || len(value) > maxClientMatcherLength {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(index > 0 && character >= '0' && character <= '9') ||
			(index > 0 && strings.ContainsRune("+.-", character)) {
			continue
		}
		return false
	}
	return true
}

// CapabilityService describes a service Phase could manage and the active
// Workflow Connections, if any, that currently provide it.
type CapabilityService struct {
	ServiceType         string          `json:"serviceType"`
	DisplayName         string          `json:"displayName"`
	CredentialProviders []string        `json:"credentialProviders"`
	ClientMatchers      []ClientMatcher `json:"clientMatchers"`
	ConnectionIDs       []string        `json:"connectionIds"`
}

// CapabilitiesResponse is safe discovery metadata. It contains neither
// credential material nor process-environment values.
type CapabilitiesResponse struct {
	SchemaVersion        int                 `json:"schemaVersion"`
	MatcherSchemaVersion int                 `json:"matcherSchemaVersion"`
	Kind                 string              `json:"kind"`
	Services             []CapabilityService `json:"services"`
}

// Validate checks the v1 credential-free discovery contract before a caller
// uses it for routing guidance. Unknown schema versions and matcher kinds fail
// closed without preventing ordinary ambient tool use.
func (r CapabilitiesResponse) Validate() error {
	if r.SchemaVersion != CurrentSchemaVersion || r.MatcherSchemaVersion != ClientMatcherSchemaVersion ||
		r.Kind != "phase.ai.capabilities" {
		return fmt.Errorf("agents: capabilities response identity is invalid")
	}
	seenServices := make(map[string]struct{}, len(r.Services))
	for _, service := range r.Services {
		if !validRequestServiceType(service.ServiceType) || service.ServiceType != strings.ToLower(service.ServiceType) ||
			service.DisplayName == "" || service.DisplayName != strings.TrimSpace(service.DisplayName) ||
			strings.IndexFunc(service.DisplayName, func(character rune) bool { return character < 32 }) >= 0 {
			return fmt.Errorf("agents: capability service metadata is invalid")
		}
		if _, duplicate := seenServices[service.ServiceType]; duplicate {
			return fmt.Errorf("agents: duplicate capability service")
		}
		seenServices[service.ServiceType] = struct{}{}
		if len(service.CredentialProviders) == 0 || len(service.ClientMatchers) == 0 {
			return fmt.Errorf("agents: capability service discovery metadata is required")
		}
		seenProviders := make(map[string]struct{}, len(service.CredentialProviders))
		for _, provider := range service.CredentialProviders {
			if !validRequestServiceType(provider) || provider != strings.ToLower(provider) {
				return fmt.Errorf("agents: capability credential provider is invalid")
			}
			if _, duplicate := seenProviders[provider]; duplicate {
				return fmt.Errorf("agents: duplicate capability credential provider")
			}
			seenProviders[provider] = struct{}{}
		}
		seenMatcherKinds := make(map[ClientMatcherKind]struct{}, len(service.ClientMatchers))
		for _, matcher := range service.ClientMatchers {
			if _, duplicate := seenMatcherKinds[matcher.Kind]; duplicate {
				return fmt.Errorf("agents: duplicate capability client matcher kind")
			}
			if err := matcher.Validate(); err != nil {
				return err
			}
			seenMatcherKinds[matcher.Kind] = struct{}{}
		}
		seenConnectionIDs := make(map[string]struct{}, len(service.ConnectionIDs))
		for _, connectionID := range service.ConnectionIDs {
			if connectionID == "" || strings.IndexFunc(connectionID, func(character rune) bool {
				return unicode.IsSpace(character) || unicode.IsControl(character)
			}) >= 0 {
				return fmt.Errorf("agents: capability connection ID is invalid")
			}
			if _, duplicate := seenConnectionIDs[connectionID]; duplicate {
				return fmt.Errorf("agents: duplicate capability connection ID")
			}
			seenConnectionIDs[connectionID] = struct{}{}
		}
	}
	return nil
}

type RequestKind string

const (
	RequestSetup             RequestKind = "setup"
	RequestCredentialUpdate  RequestKind = "credential_update"
	RequestConnectionUpdate  RequestKind = "connection_update"
	RequestConnectionRemoval RequestKind = "connection_removal"
	// RequestAccessChange asks to allow a call the access policy asks about,
	// or to renew time-limited access.
	RequestAccessChange RequestKind = "access_change"
	// RequestContextUpdate asks to change the Workflow's saved context text.
	RequestContextUpdate RequestKind = "context_update"
)

type RequestStatus string

const (
	RequestPending   RequestStatus = "pending"
	RequestApproved  RequestStatus = "approved"
	RequestDenied    RequestStatus = "denied"
	RequestExpired   RequestStatus = "expired"
	RequestCancelled RequestStatus = "cancelled"
)

// RequestRuntimeAction tells the runtime owner how to consume a terminal
// request result without embedding CLI- or harness-specific behavior in the
// shared API contract.
type RequestRuntimeAction string

const (
	RequestRuntimeActionRetry           RequestRuntimeAction = "retry"
	RequestRuntimeActionRestartRequired RequestRuntimeAction = "restart_required"
)

// CreateRequestInput asks a member for something. A request without an Action
// is a packaged-service setup or credential update and needs
// CredentialProvider, CredentialName and Markdown. A request with an Action
// asks for a change a member reviews: the action is what they review, so
// those members, Title and Markdown are all optional. Action is opaque,
// versioned JSON; see ValidateRequestAction. DurationSeconds asks for
// time-limited access and is valid only on a request that ends in access;
// absent, the organisation's default applies.
type CreateRequestInput struct {
	SchemaVersion int `json:"schemaVersion,omitempty"`
	// WorkflowID names the Workflow the request is for. A User or Service
	// Account must give it; an Agent token may leave it out.
	WorkflowID         string          `json:"workflowId,omitempty"`
	ConnectionID       string          `json:"connectionId,omitempty"`
	CredentialID       string          `json:"credentialId,omitempty"`
	Kind               RequestKind     `json:"kind"`
	Title              string          `json:"title,omitempty"`
	CredentialProvider string          `json:"credentialProvider,omitempty"`
	CredentialName     string          `json:"credentialName,omitempty"`
	ServiceType        string          `json:"serviceType,omitempty"`
	Markdown           string          `json:"markdown"`
	Action             json.RawMessage `json:"action,omitempty"`
	DurationSeconds    *int            `json:"durationSeconds,omitempty"`
	DedupKey           string          `json:"dedupKey,omitempty"`
	RelatedRequestID   string          `json:"relatedRequestId,omitempty"`
}

// RequestProgress carries safe, resumable setup selections. It deliberately
// cannot carry secret values, source producer credentials, or bearer tokens.
type RequestProgress struct {
	Revision           string `json:"revision,omitempty"`
	Stage              string `json:"stage,omitempty"`
	CredentialID       string `json:"credentialId,omitempty"`
	CredentialName     string `json:"credentialName,omitempty"`
	CredentialProvider string `json:"credentialProvider,omitempty"`
	CredentialRevision string `json:"credentialRevision,omitempty"`
	ConnectionID       string `json:"connectionId,omitempty"`
	GrantID            string `json:"grantId,omitempty"`
}

// RequestResolution records the resources and revisions that were approved.
// Runtime owners must refresh trusted configuration before using the result.
type RequestResolution struct {
	Revision           string `json:"revision,omitempty"`
	CredentialID       string `json:"credentialId,omitempty"`
	CredentialRevision string `json:"credentialRevision,omitempty"`
	ConnectionID       string `json:"connectionId,omitempty"`
	GrantID            string `json:"grantId,omitempty"`
	// FollowOnRequestID is the pending request for the part of this one its
	// approver could not decide.
	FollowOnRequestID string `json:"followOnRequestId,omitempty"`
}

type ListRequestsResponse struct {
	SchemaVersion int            `json:"schemaVersion"`
	Requests      []AgentRequest `json:"requests"`
}

type AgentRequest struct {
	SchemaVersion      int                  `json:"schemaVersion,omitempty"`
	ID                 string               `json:"id"`
	Revision           string               `json:"revision,omitempty"`
	WorkflowID         string               `json:"workflowId,omitempty"`
	GrantID            string               `json:"grantId,omitempty"`
	ConnectionID       string               `json:"connectionId,omitempty"`
	CredentialID       string               `json:"credentialId,omitempty"`
	Kind               RequestKind          `json:"kind,omitempty"`
	Title              string               `json:"title,omitempty"`
	CredentialProvider string               `json:"credentialProvider,omitempty"`
	CredentialName     string               `json:"credentialName,omitempty"`
	ServiceType        string               `json:"serviceType,omitempty"`
	Markdown           string               `json:"markdown,omitempty"`
	Action             json.RawMessage      `json:"action,omitempty"`
	Status             RequestStatus        `json:"status"`
	Cooldown           bool                 `json:"cooldown,omitempty"`
	ApprovalURL        string               `json:"approvalUrl,omitempty"`
	RuntimeAction      RequestRuntimeAction `json:"runtimeAction,omitempty"`
	ResolutionNote     string               `json:"resolutionNote,omitempty"`
	Progress           *RequestProgress     `json:"progress,omitempty"`
	Resolution         *RequestResolution   `json:"resolution,omitempty"`
	RelatedRequestID   string               `json:"relatedRequestId,omitempty"`
	CreatedAt          *time.Time           `json:"createdAt,omitempty"`
	UpdatedAt          *time.Time           `json:"updatedAt,omitempty"`
	ResolvedAt         *time.Time           `json:"resolvedAt,omitempty"`
	RequestExpiresAt   *time.Time           `json:"requestExpiresAt,omitempty"`
}
