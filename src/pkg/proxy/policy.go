package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
)

// Access policy enforcement.
//
// A policy lives on the Connection and says which calls
// are allowed, need a member's approval (ask), or are blocked. The proxy
// evaluates it for every request it would inject a credential into, before
// the credential is swapped in or attached:
//
//  1. Classify the call (ClassifyCall) by its HTTP method alone, on every HTTP
//     Connection, AWS included. A request that could run as something else
//     gets that as a further candidate: a method named by a method override,
//     an update for a protocol upgrade, whose traffic the proxy does not see,
//     and a create for an AWS request that names an action without being the
//     POST an action is sent as.
//  2. The secret guard runs first and is not part of this file's evaluation:
//     a credential-minting call never reaches it (see minting.go).
//  3. Every rule that matches is collected and the strongest effect wins:
//     block, then ask, then allow. With no matching rule the policy's default
//     applies.
//  4. An ask is turned into an allow by a temporary allow that matches the
//     call and has not expired. Expiry is read from the clock on every call.
//     A temporary allow never changes a block.
//
// A Connection without a policy, or with one that only allows, is not
// evaluated at all and behaves exactly as it did before policies existed.

var percentEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// ErrCallUninspectable is returned when a call cannot be classified, for
// example a form body too large to read for its _method. Callers fail closed.
var ErrCallUninspectable = errors.New("request could not be classified for the access policy")

// ClassifiedCall is one class a request may belong to. Method is set when the
// candidate would run as another HTTP method than the request's own, one named
// by a method override; rules are then matched against that method.
type ClassifiedCall struct {
	Class  string
	Method string
}

// PolicyApplies reports whether the Connection's calls are evaluated against
// its policy: any HTTP Connection whose policy can stop something.
func PolicyApplies(connection agentapi.Connection) bool {
	return connection.Protocol == "http" && connection.Policy.Restricts()
}

// ClassifyCall returns every class req could belong to on the Connection,
// most often exactly one: its method's. It may buffer a bounded form body to
// read a _method field, and always leaves req forwardable.
func ClassifyCall(req *http.Request, connection agentapi.Connection) ([]ClassifiedCall, error) {
	if req == nil || req.URL == nil {
		return nil, ErrCallUninspectable
	}
	calls := []ClassifiedCall{{Class: classifyHTTPMethod(req.Method)}}
	// What travels over an upgraded connection is never inspected, so the
	// upgrade is also an update.
	if isUpgradeRequest(req) {
		calls = appendCall(calls, ClassifiedCall{Class: agentapi.ClassUpdate})
	}
	methods := overriddenMethods(req)
	// AWS never reads _method from a body, and its bodies can be large uploads.
	if strings.EqualFold(connection.ServiceType, "aws") {
		named, err := awsActionOutsideAPOST(req)
		if err != nil {
			return nil, err
		}
		if named {
			calls = appendCall(calls, ClassifiedCall{Class: agentapi.ClassCreate})
		}
	} else {
		formMethods, err := formOverriddenMethods(req)
		if err != nil {
			return nil, err
		}
		methods = append(methods, formMethods...)
	}
	for _, method := range methods {
		calls = appendCall(calls, ClassifiedCall{Class: classifyHTTPMethod(method), Method: method})
	}
	return calls, nil
}

// classifyHTTPMethod is the class of a call run with the method.
func classifyHTTPMethod(method string) string {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return agentapi.ClassRead
	case http.MethodPost:
		return agentapi.ClassCreate
	case http.MethodPut, http.MethodPatch:
		return agentapi.ClassUpdate
	case http.MethodDelete:
		return agentapi.ClassDelete
	default:
		return agentapi.ClassUpdate
	}
}

// awsActionOutsideAPOST reports whether an AWS request names an action
// without being a POST.
//
// An AWS action is sent as a POST and so is a create, whatever it does. A
// query-protocol service takes the same action over GET, though, with
// nothing else changed. Such a request is also a create, or reading would be
// every action of those services. Which action it names is not looked at.
//
// Like the secret guard, this takes every selector the request carries, and
// reads no body but the small form a query-protocol service acts on.
func awsActionOutsideAPOST(req *http.Request) (bool, error) {
	if strings.EqualFold(req.Method, http.MethodPost) {
		return false, nil
	}
	service := awsScopeService(req)
	var (
		operations []string
		err        error
	)
	if awsQueryProtocolCall(req, service) {
		operations, err = awsOperations(req, service)
	} else {
		operations, err = awsHeaderAndQueryOperations(req)
	}
	if err != nil {
		return false, ErrCallUninspectable
	}
	return len(operations) > 0, nil
}

func appendCall(calls []ClassifiedCall, call ClassifiedCall) []ClassifiedCall {
	for _, existing := range calls {
		if existing == call {
			return calls
		}
	}
	return append(calls, call)
}

// methodOverrideHeaders and methodOverrideParameter are how a client asks a
// server to treat a request as another method. Whether the upstream honours
// one is not known here, so the named method is a further candidate.
var methodOverrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

const methodOverrideParameter = "_method"

// overriddenMethods returns the methods a request asks to be run as, other
// than its own, in upper case. A name that is no HTTP method is kept: it is
// classified like any unknown method, as an update.
func overriddenMethods(req *http.Request) []string {
	var methods []string
	add := func(value string) {
		for _, name := range strings.Split(value, ",") {
			name = strings.ToUpper(strings.TrimSpace(name))
			if name == "" || name == strings.ToUpper(req.Method) {
				continue
			}
			known := false
			for _, existing := range methods {
				known = known || existing == name
			}
			if !known {
				methods = append(methods, name)
			}
		}
	}
	for _, header := range methodOverrideHeaders {
		for _, value := range req.Header.Values(header) {
			add(value)
		}
	}
	values, readable := overrideParameterValues(req.URL.RawQuery)
	for _, value := range values {
		add(value)
	}
	// A value the proxy cannot read may still name a method.
	if !readable {
		add("UNKNOWN")
	}
	return methods
}

// overrideParameterValues returns what a query string or an urlencoded form
// gives the override parameter. Servers split one differently and PHP names
// the parameter loosely, so it is read every way: split at "&" alone and at
// ";" too, as Rack did before 3.0, and under each name overrideParameterName
// takes. readable is false when one of its values cannot be unescaped.
func overrideParameterValues(encoded string) (values []string, readable bool) {
	readable = true
	read := func(pieces []string) {
		for _, piece := range pieces {
			name, value, _ := strings.Cut(piece, "=")
			// A name that cannot be unescaped is the parameter to no server.
			if name, err := url.QueryUnescape(name); err != nil || !overrideParameterName(name) {
				continue
			}
			value, err := url.QueryUnescape(value)
			if err != nil {
				readable = false
				continue
			}
			values = append(values, value)
		}
	}
	read(strings.Split(encoded, "&"))
	if strings.Contains(encoded, ";") {
		read(strings.FieldsFunc(encoded, func(separator rune) bool { return separator == '&' || separator == ';' }))
	}
	return values, readable
}

// overrideParameterName reports whether a server may read the name as
// "_method". PHP drops leading spaces from a name and reads "." as "_".
func overrideParameterName(name string) bool {
	name = strings.TrimLeft(name, " ")
	return name == methodOverrideParameter || name == ".method"
}

// formOverriddenMethods reads _method from a POST form body, where Rails
// (Rack), Laravel and Symfony look for it. It buffers a bounded body and
// leaves req forwardable; a form body it cannot read refuses the call.
func formOverriddenMethods(req *http.Request) ([]string, error) {
	if !strings.EqualFold(req.Method, http.MethodPost) || req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0 {
		return nil, nil
	}
	if isMultipart(req) {
		return multipartOverriddenMethods(req)
	}
	// Rack also takes a POST without a Content-Type as a form.
	mediaType, _, _ := strings.Cut(req.Header.Get("Content-Type"), ";")
	if mediaType = strings.ToLower(strings.TrimSpace(mediaType)); mediaType != "" && mediaType != "application/x-www-form-urlencoded" {
		return nil, nil
	}
	if req.ContentLength > maximumMintingInspectionBytes {
		return nil, ErrCallUninspectable
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, maximumMintingInspectionBytes+1))
	_ = req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(data))
	if err != nil || int64(len(data)) > maximumMintingInspectionBytes {
		return nil, ErrCallUninspectable
	}
	values, readable := overrideParameterValues(string(data))
	if !readable {
		return nil, ErrCallUninspectable
	}
	var methods []string
	for _, value := range values {
		if name := strings.ToUpper(strings.TrimSpace(value)); name != "" && name != http.MethodPost {
			methods = append(methods, name)
		}
	}
	return methods, nil
}

// multipartOverriddenMethods reads the _method fields in the first bytes of a
// multipart body, the bound a urlencoded body has, and leaves req forwarding
// the whole body unchanged. An upload is never refused or held for its size:
// what follows those bytes is searched as it is sent on, and a _method field
// there ends the request with ErrLateMethodOverride (see multipart_override.go).
func multipartOverriddenMethods(req *http.Request) ([]string, error) {
	body := req.Body
	prefix, err := io.ReadAll(io.LimitReader(body, maximumMintingInspectionBytes))
	req.Body = prefixedBody{Reader: io.MultiReader(bytes.NewReader(prefix), body), Closer: body}
	if err != nil {
		return nil, ErrCallUninspectable
	}
	// Without a boundary no server reads the body as parts.
	delimiters := multipartDelimiters(req)
	if len(delimiters) == 0 {
		return nil, nil
	}
	whole := int64(len(prefix)) < maximumMintingInspectionBytes
	methods, resume, err := multipartOverrides(prefix, whole, delimiters)
	if err != nil {
		return nil, err
	}
	if !whole {
		rest := &multipartOverrideGuard{source: io.MultiReader(bytes.NewReader(prefix[resume:]), body), delimiters: delimiters}
		req.Body = prefixedBody{Reader: io.MultiReader(bytes.NewReader(prefix[:resume]), rest), Closer: body}
	}
	return methods, nil
}

// prefixedBody replays the bytes already read from a body, then the rest.
type prefixedBody struct {
	io.Reader
	io.Closer
}

// isUpgradeRequest reports whether the request asks to switch protocols, as a
// WebSocket handshake does.
func isUpgradeRequest(req *http.Request) bool {
	if req.Header.Get("Upgrade") == "" {
		return false
	}
	for _, value := range req.Header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// PolicyDecision is the outcome of evaluating one call.
type PolicyDecision struct {
	// Effect is allow, ask or block.
	Effect string
	// Class and Method are those of the candidate that decided the effect.
	// Method is the method that candidate runs as: the request's own, or one
	// named by a method override.
	Class  string
	Method string
	// Rule is the rule that decided the effect, with its position in the
	// policy; it is nil when the policy's default did.
	Rule      *agentapi.PolicyRule
	RuleIndex int
	// TemporaryAllowID names the temporary allow that turned an ask into an
	// allow.
	TemporaryAllowID string
}

// EvaluateAccessPolicy decides one call. calls holds the classes the request
// may belong to; the strongest effect across them wins, so an ambiguous
// request is judged by the most restricted thing it could be.
func EvaluateAccessPolicy(policy *agentapi.AccessPolicy, calls []ClassifiedCall, req *http.Request, now time.Time) PolicyDecision {
	if policy == nil {
		return PolicyDecision{Effect: agentapi.PolicyAllow}
	}
	if len(calls) == 0 {
		calls = []ClassifiedCall{{Class: agentapi.ClassUpdate}}
	}
	path, comparable := policyPath(req)
	var decision PolicyDecision
	for index, call := range calls {
		method := call.Method
		if method == "" {
			method = req.Method
		}
		candidate := evaluateCall(policy, call, method, path, comparable, now)
		if index == 0 || effectRank(candidate.Effect) > effectRank(decision.Effect) {
			decision = candidate
		}
	}
	return decision
}

func evaluateCall(policy *agentapi.AccessPolicy, call ClassifiedCall, method, path string, comparable bool, now time.Time) PolicyDecision {
	decision := PolicyDecision{Class: call.Class, Method: strings.ToUpper(method), RuleIndex: -1}
	for index := range policy.Rules {
		rule := &policy.Rules[index]
		if !ruleMatches(rule, call, method, path, comparable) {
			continue
		}
		if decision.Rule == nil || effectRank(rule.Effect) > effectRank(decision.Effect) {
			decision.Effect, decision.Rule, decision.RuleIndex = rule.Effect, rule, index
		}
	}
	if decision.Rule == nil {
		decision.Effect = policy.Default
		if decision.Effect == "" {
			decision.Effect = agentapi.PolicyAllow
		}
	}
	if decision.Effect != agentapi.PolicyAsk {
		return decision
	}
	for _, allow := range policy.TemporaryAllows {
		if !now.Before(allow.ExpiresAt) {
			continue
		}
		if targetMatches(allow.Class, allow.Match, call, method, path, comparable, false) {
			decision.Effect, decision.TemporaryAllowID = agentapi.PolicyAllow, allow.ID
			break
		}
	}
	return decision
}

// ruleMatches decides whether a rule applies to the call. A path rule cannot
// be compared with a path the proxy cannot bring into canonical form. Such a
// request is then treated as matching every ask or block path rule and no
// allow path rule, so an odd spelling of a path never slips past a rule.
//
// For the same reason path globs are compared in two ways. A rule that stops
// a call (ask, block) matches loosely: letter case, one trailing slash and a
// ";params" tail are ignored, because many servers route "/v1/admin",
// "/V1/Admin/" and "/v1/admin;x" to the same place. A rule that lets a call
// through (allow) and a temporary allow match the path exactly as sent, so a
// respelled path never borrows an allow written for another one.
func ruleMatches(rule *agentapi.PolicyRule, call ClassifiedCall, method, path string, comparable bool) bool {
	if rule.Match != nil && rule.Match.Path != "" && !comparable {
		return rule.Effect != agentapi.PolicyAllow && methodMatches(rule.Match.Methods, method)
	}
	return targetMatches(rule.Class, rule.Match, call, method, path, comparable, rule.Effect != agentapi.PolicyAllow)
}

// targetMatches is true when a rule's or an allow's one target (class or
// match) covers the call. loose selects how a path glob is compared; see
// ruleMatches.
func targetMatches(ruleClass string, match *agentapi.PolicyMatch, call ClassifiedCall, method, path string, comparable, loose bool) bool {
	if match == nil {
		return ruleClass != "" && ruleClass == call.Class
	}
	if !methodMatches(match.Methods, method) {
		return false
	}
	if match.Path == "" {
		return len(match.Methods) > 0
	}
	if !comparable {
		return false
	}
	if loose {
		return looseGlobMatch(match.Path, path)
	}
	return globMatch(match.Path, path)
}

func methodMatches(methods []string, method string) bool {
	if len(methods) == 0 {
		return true
	}
	method = strings.ToUpper(method)
	for _, candidate := range methods {
		if candidate == method {
			return true
		}
	}
	return false
}

func effectRank(effect string) int {
	switch effect {
	case agentapi.PolicyBlock:
		return 3
	case agentapi.PolicyAsk:
		return 2
	default:
		return 1
	}
}

// policyPath returns the request path in the form path globs are matched
// against, the same one host rules use, and whether it could be produced.
func policyPath(req *http.Request) (string, bool) {
	if req == nil || req.URL == nil {
		return "", false
	}
	canonical, err := canonicalHTTPPath(req.URL.EscapedPath())
	if err != nil {
		return "", false
	}
	return canonical, true
}

// ExactPathGlob returns a path glob that matches exactly the request's path
// and nothing else, for the narrowest allow a blocked call can ask for. It
// reports false when the path cannot be written as one: it is not canonical,
// is longer than a glob may be, or holds a control character.
func ExactPathGlob(req *http.Request) (string, bool) {
	path, comparable := policyPath(req)
	// The Console refuses a decoded path that still reads as a percent escape.
	if !comparable || percentEscape.MatchString(path) {
		return "", false
	}
	var escaped strings.Builder
	for _, character := range path {
		switch {
		case character < 0x20 || (character >= 0x7f && character <= 0x9f):
			return "", false
		case character == '*' || character == '?' || character == '[':
			escaped.WriteString("[" + string(character) + "]")
		default:
			escaped.WriteRune(character)
		}
	}
	if escaped.Len() > 1024 || !globMatch(escaped.String(), path) {
		return "", false
	}
	return escaped.String(), true
}
