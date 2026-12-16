package agentapi

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

// Provider rules: data about a packaged service that the Console's manifest
// owns and sends with each Connection, so a new provider needs no new CLI.
// The mechanics that apply them (naming an AWS action, path normalisation,
// the comparison rules) stay in pkg/proxy.
//
// Like a policy, the guard is decoded strictly: rules this client cannot read
// in full are never enforced in part, and the Connection is unavailable
// instead (see AccessPolicyFailure).

const (
	// ProviderRulesMissing is the reason an AWS Connection is unavailable when
	// the Console sent it without its secret guard, so its calls could not be
	// guarded.
	ProviderRulesMissing = "provider_rules_missing"
	// SecretGuardUnsupported is the reason a Connection is unavailable when its
	// secret guard holds something this client cannot read or apply.
	SecretGuardUnsupported = "secret_guard_unsupported"

	maxCredentialEnvironmentNames  = 64
	maxCredentialEnvironmentLength = 128
)

// SecretGuard is the provider's credential-minting guard: the calls that would
// hand back a new credential. See pkg/proxy/minting.go.
type SecretGuard struct {
	// Operations: AWS signing service -> operation names, for providers whose
	// calls the client can name.
	Operations map[string][]string `json:"operations,omitempty"`
	Paths      []SecretGuardPath   `json:"paths,omitempty"`
	// GraphQL: fields of a GraphQL API, which a path rule cannot tell apart.
	GraphQL []SecretGuardGraphQL `json:"graphql,omitempty"`

	raw         json.RawMessage
	unsupported bool
}

// SecretGuardPath matches a call by method, path pattern (path.Match) and,
// optionally, a query parameter the request carries.
type SecretGuardPath struct {
	Method  string `json:"method,omitempty"`
	Pattern string `json:"pattern"`
	Query   string `json:"query,omitempty"`
	// Operation names the call in the refusal and the audit event.
	Operation string `json:"operation"`
	// Services limits an AWS rule to requests signed for one of these
	// services, so an S3 object key that happens to share the path is not
	// blocked. An unknown service still matches, failing closed.
	Services []string `json:"services,omitempty"`
	// HostLabel further limits a rule to hosts that carry this DNS label, for
	// a service whose signing name is shared with unrelated APIs.
	HostLabel string `json:"hostLabel,omitempty"`
}

// SecretGuardGraphQL names the fields of the GraphQL API at a path (path.Match
// pattern) that hand back a new credential. Every call to such an API has the
// same method and path and says what it does in its document, so a request is
// refused when its document names one of the fields, wherever it does.
type SecretGuardGraphQL struct {
	Pattern string                    `json:"pattern"`
	Fields  []SecretGuardGraphQLField `json:"fields"`
}

// SecretGuardGraphQLField is one field, and what to call it in the refusal and
// the audit event.
type SecretGuardGraphQLField struct {
	Name      string `json:"name"`
	Operation string `json:"operation"`
}

func (g *SecretGuard) UnmarshalJSON(data []byte) error {
	*g = SecretGuard{raw: append(json.RawMessage(nil), data...)}
	var wire struct {
		Operations map[string][]string  `json:"operations"`
		Paths      []SecretGuardPath    `json:"paths"`
		GraphQL    []SecretGuardGraphQL `json:"graphql"`
	}
	if strictDecode(data, &wire) != nil || validateSecretGuard(wire.Operations, wire.Paths, wire.GraphQL) != nil {
		g.unsupported = true
		return nil
	}
	g.Operations, g.Paths, g.GraphQL = wire.Operations, wire.Paths, wire.GraphQL
	return nil
}

func (g SecretGuard) MarshalJSON() ([]byte, error) {
	if len(g.raw) > 0 {
		return g.raw, nil
	}
	type plain SecretGuard
	return json.Marshal(plain(g))
}

// Unsupported reports whether the guard could not be read in full.
func (g *SecretGuard) Unsupported() bool { return g != nil && g.unsupported }

func validateSecretGuard(operations map[string][]string, paths []SecretGuardPath, graphQL []SecretGuardGraphQL) error {
	// A guard with nothing in it would read as "nothing to block".
	if len(operations) == 0 && len(paths) == 0 && len(graphQL) == 0 {
		return fmt.Errorf("secret guard has no rules")
	}
	for _, rule := range graphQL {
		if !validGuardPattern(rule.Pattern) || len(rule.Fields) == 0 {
			return fmt.Errorf("secret guard GraphQL rule is incomplete")
		}
		for _, field := range rule.Fields {
			if !GraphQLName(field.Name) || strings.TrimSpace(field.Operation) == "" {
				return fmt.Errorf("secret guard GraphQL field is incomplete")
			}
		}
	}
	for service, names := range operations {
		if service == "" || len(names) == 0 {
			return fmt.Errorf("secret guard operations need a service and names")
		}
		for _, name := range names {
			if strings.TrimSpace(name) == "" {
				return fmt.Errorf("secret guard operation is empty")
			}
		}
	}
	for _, rule := range paths {
		if !validGuardPattern(rule.Pattern) || rule.Operation == "" || rule.Method != strings.ToUpper(rule.Method) || hasEmpty(rule.Services) {
			return fmt.Errorf("secret guard path rule is incomplete")
		}
	}
	return nil
}

// validGuardPattern reports whether a rule's pattern is a path and one
// path.Match can read. A malformed pattern matches nothing, so a rule that
// held one would guard nothing.
func validGuardPattern(pattern string) bool {
	if !strings.HasPrefix(pattern, "/") {
		return false
	}
	_, err := path.Match(strings.ToLower(pattern), "/")
	return err == nil
}

// GraphQLName reports whether value is one GraphQL name: a letter or an
// underscore, then letters, digits and underscores.
func GraphQLName(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		if !GraphQLNameByte(value[index]) || (index == 0 && value[0] >= '0' && value[0] <= '9') {
			return false
		}
	}
	return true
}

// GraphQLNameByte reports whether a byte can be part of a GraphQL name.
func GraphQLNameByte(character byte) bool {
	return character == '_' ||
		(character >= '0' && character <= '9') ||
		(character >= 'A' && character <= 'Z') ||
		(character >= 'a' && character <= 'z')
}

// hasEmpty reports whether a list has an empty or blank entry, which no guard
// rule may name.
func hasEmpty(list []string) bool {
	for _, entry := range list {
		if strings.TrimSpace(entry) == "" {
			return true
		}
	}
	return false
}

// AWSRulesIncomplete reports whether an AWS Connection's guard, though read in
// full, names no guarded operations. Only the shape is checked; the Console
// owns and tests the content.
func (c Connection) AWSRulesIncomplete() bool {
	return c.AWSRulesRequired() && c.SecretGuard != nil && len(c.SecretGuard.Operations) == 0
}

// AWSRulesRequired reports whether the Connection's calls are AWS calls: the
// aws service, or one signed with SigV4. Its secret guard must come with it;
// without it the Connection is not used.
func (c Connection) AWSRulesRequired() bool {
	if strings.EqualFold(strings.TrimSpace(c.ServiceType), "aws") {
		return true
	}
	for _, injection := range c.EffectiveInjections() {
		if injection.Action == "aws_sigv4" {
			return true
		}
	}
	return false
}

// providerRulesFailure names why the Connection's provider rules cannot be
// enforced, or is empty when they can.
func (c Connection) providerRulesFailure() string {
	// The guard applies to every call, so a guard this client cannot read
	// always makes the Connection unusable.
	if c.SecretGuard.Unsupported() {
		return SecretGuardUnsupported
	}
	if c.AWSRulesRequired() && c.SecretGuard == nil {
		return ProviderRulesMissing
	}
	if c.AWSRulesIncomplete() {
		return SecretGuardUnsupported
	}
	return ""
}

// ValidateCredentialEnvironment checks the names of the variables a
// provider's own tools read credentials from. They are exported to the
// Agent's processes as one comma-separated list, so each must be a plain
// upper-case environment name.
func ValidateCredentialEnvironment(names []string) error {
	if len(names) > maxCredentialEnvironmentNames {
		return fmt.Errorf("credentialEnvironment lists more than %d names", maxCredentialEnvironmentNames)
	}
	for _, name := range names {
		if name == "" || len(name) > maxCredentialEnvironmentLength || name != strings.ToUpper(name) || !validEnvironmentName(name) {
			return fmt.Errorf("credentialEnvironment contains an invalid name")
		}
	}
	return nil
}
