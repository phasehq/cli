package aiproxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
	"github.com/phasehq/cli/internal/remoteapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

var errRefreshedConfigRejected = errors.New("Agent refreshed config was rejected")

type binding struct {
	connection agentapi.Connection
}

type connectionAuthorizationDecision struct {
	allowed bool
	code    string
	reason  string
	message string
	status  int
}

type runtimeState struct {
	mu        sync.RWMutex
	refreshMu sync.Mutex

	// envelope goes with every Console call of this start of the proxy: the
	// Workflow, what this client can do and the run label. The token alone
	// says who is calling.
	envelope          agentapi.RuntimeEnvelope
	runtimeCapability agentapi.SensitiveString
	generation        int
	configEnv         map[string]string
	bindings          []*binding
	healthy           bool
	changed           chan struct{}
	// decoys is shared with the owning Engine so credential generations issued
	// to earlier starts of the proxy in the same process stay translatable.
	decoys *decoyHistory
	// refreshRequests asks the monitor for one extra config refresh. It is fed
	// only when an upstream refuses a custom Connection's credential.
	refreshRequests      chan struct{}
	rejectionMu          sync.Mutex
	lastRejectionRefresh time.Time
	// environmentHolds is supplied by the engine. It reports whether the
	// process environment compiled for a refreshed configuration is already
	// satisfied by the one this proxy started with; see replaceConfig.
	environmentHolds func(*agentapi.RuntimeConfig) bool
	// leakSettings is supplied by the engine: it takes in what each config
	// taken in says the proxy looks for in model traffic.
	leakSettings func(*agentapi.RuntimeLeakProtection)
	// retiredEnvironment holds what custom Connections removed from the
	// running proxy had exported. Those variables stay behind in processes
	// that already started; they name decoys nothing accepts any more.
	retiredEnvironment map[string]string
	// expired are this Workflow's grants whose time limit passed recently, as
	// the Console last listed them. They carry nothing the Agent's processes
	// were given, so they change in place.
	expired []agentapi.ExpiredConnection
	// apps are the Workflow's app Connections, as the Console last listed
	// them. The proxy only reports them; nothing is routed for them.
	apps []agentapi.AppConnection
	// presets and hints are this proxy's own memory: the Console's preset list,
	// and recent dead ends with what to ask for to get past them.
	presets *presetCache
	hints   *hintLog

	client *agentapi.Client
	fatal  chan error
	once   sync.Once
}

func newRuntimeStateWithCapability(session *airuntime.ProxySession, runtimeCapability agentapi.SensitiveString) (*runtimeState, error) {
	if session == nil || session.Config == nil || session.Client == nil || session.CA == nil {
		return nil, errors.New("Agent proxy session is incomplete")
	}
	if runtimeCapability.Reveal() == "" {
		return nil, errors.New("Agent runtime capability is unavailable")
	}
	if session.Envelope.Run == "" || session.Config.Run != session.Envelope.Run {
		return nil, errors.New("Agent proxy config does not belong to this start of the proxy")
	}
	if err := agentapi.ValidateAgentVisibleEnvironment(session.Config.ConfigEnv, session.Config.Connections); err != nil {
		return nil, err
	}
	bindings, err := parseBindings(session.Config.Connections)
	if err != nil {
		return nil, err
	}
	return &runtimeState{
		envelope:          session.Envelope,
		runtimeCapability: runtimeCapability,
		generation:        session.Config.ConfigGeneration,
		configEnv:         cloneStringMap(session.Config.ConfigEnv),
		bindings:          bindings,
		healthy:           true,
		changed:           make(chan struct{}),
		refreshRequests:   make(chan struct{}, 1),
		expired:           append([]agentapi.ExpiredConnection(nil), session.Config.ExpiredConnections...),
		apps:              append([]agentapi.AppConnection(nil), session.Config.AppConnections...),
		presets:           newPresetCache(session.Client),
		hints:             &hintLog{},
		client:            session.Client,
		fatal:             make(chan error, 1),
	}, nil
}

// upstreamRejectionRefreshInterval bounds the extra config refreshes a proxy
// may trigger. Runtime API calls count against the plan rate limit.
const upstreamRejectionRefreshInterval = 30 * time.Second

// requestRefreshAfterRejection is called when an upstream answers 401 or 403
// to a request carrying a custom Connection's credential: the value may have
// been replaced in the Console since the last refresh. It asks the monitor
// for one refresh, at most once per interval, and never waits for it.
func (s *runtimeState) requestRefreshAfterRejection(now time.Time) bool {
	s.rejectionMu.Lock()
	defer s.rejectionMu.Unlock()
	if !s.lastRejectionRefresh.IsZero() && now.Sub(s.lastRejectionRefresh) < upstreamRejectionRefreshInterval {
		return false
	}
	select {
	case s.refreshRequests <- struct{}{}:
		s.lastRejectionRefresh = now
		return true
	default:
		return false
	}
}

func parseBindings(connections []agentapi.Connection) ([]*binding, error) {
	bindings := make([]*binding, 0, len(connections))
	seen := make(map[string]bool)
	for index := range connections {
		connection := connections[index]
		if connection.GrantID == "" || connection.ConnectionID == "" || connection.CredentialID == "" ||
			connection.CredentialProvider == "" || connection.CredentialName == "" {
			return nil, errors.New("Agent binding has incomplete grant or credential identity")
		}
		if seen[connection.ConnectionID] {
			return nil, errors.New("duplicate Connection ID")
		}
		seen[connection.ConnectionID] = true
		// A binding newer than this client makes only its Connection unavailable.
		for _, environmentBinding := range connection.EnvironmentBindings {
			if err := environmentBinding.Validate(); err != nil && !connection.EnvironmentBindingsUnsupported() {
				return nil, fmt.Errorf("Agent binding %s: %w", connection.ConnectionID, err)
			}
		}
		// A whenAbsent newer than this client is not refused here: it makes only
		// its Connection unavailable (see AccessPolicyFailure).
		for _, injection := range connection.EffectiveInjections() {
			for _, role := range []string{"username", "password", "accessKeyId", "secretAccessKey", "sessionToken"} {
				if _, status := agentapi.ResolveMaterial(injection.ValueFrom.Fields, role); status == agentapi.MaterialAmbiguous {
					return nil, fmt.Errorf("Agent binding %s has an ambiguous credential role mapping", connection.ConnectionID)
				}
			}
		}
		listed := len(connection.Injections) > 0
		switch connection.Protocol {
		case "http":
			// The single injection may repeat the first list entry for an older
			// reader, but must never name a different finalizer. Request signing
			// is a finalizer of its own and cannot be one entry of a list.
			if listed && connection.Injection.Action != "" && connection.Injection.Action != connection.Injections[0].Action {
				return nil, fmt.Errorf("Agent HTTP binding %s has conflicting injections", connection.ConnectionID)
			}
			for _, injection := range connection.EffectiveInjections() {
				switch injection.Action {
				case "set_header", "replace_header", "remove_header", "set_param", "set_path", "replace_path_regex", "basic_auth":
					continue
				case "aws_sigv4":
					if !listed {
						continue
					}
				}
				return nil, fmt.Errorf("Agent HTTP binding %s uses unsupported injection action %q", connection.ConnectionID, injection.Action)
			}
		case "postgres":
			if listed || connection.Injection.Action != "pg_handshake" {
				return nil, fmt.Errorf("Agent PostgreSQL binding %s has an invalid finalizer", connection.ConnectionID)
			}
			if connection.DecoyMaterial["password"] == "" {
				return nil, fmt.Errorf("Agent PostgreSQL binding %s has no decoy password", connection.ConnectionID)
			}
		default:
			return nil, fmt.Errorf("Agent binding %s uses unsupported protocol %q", connection.ConnectionID, connection.Protocol)
		}
		if len(connection.Hosts) == 0 {
			return nil, fmt.Errorf("Agent HTTP binding %s has no host rules", connection.ConnectionID)
		}
		for _, rule := range connection.Hosts {
			if rule.Match != "exact" && rule.Match != "suffix" {
				return nil, fmt.Errorf("Agent HTTP binding %s has an invalid host rule", connection.ConnectionID)
			}
		}
		if err := validateConnectionAuthorization(connection.Authorization); err != nil {
			return nil, fmt.Errorf("Agent binding %s: %w", connection.ConnectionID, err)
		}
		if err := agentapi.ValidateCredentialEnvironment(connection.CredentialEnvironment); err != nil {
			return nil, fmt.Errorf("Agent binding %s: %w", connection.ConnectionID, err)
		}
		bindings = append(bindings, &binding{connection: connection})
	}
	return bindings, nil
}

func validateConnectionAuthorization(authorization agentapi.ConnectionAuthorization) error {
	if authorization.Version != 1 || authorization.Mode != "connection" ||
		authorization.AccessMode != "allow" || authorization.State != "allowed" {
		return errors.New("connection authorization is not a supported allow attestation")
	}
	return nil
}

func (b *binding) authorizationDecision(now time.Time) connectionAuthorizationDecision {
	if b == nil {
		return connectionAuthorizationDecision{code: "agent_connection_denied", reason: "missing_binding", message: "The Agent connection is unavailable.", status: http.StatusForbidden}
	}
	if b.connection.CredentialExpiresAt != nil && !now.Before(*b.connection.CredentialExpiresAt) {
		return connectionAuthorizationDecision{code: "agent_credential_expired", reason: "credential_expired", message: "The Connection credential has expired.", status: http.StatusForbidden}
	}
	// Time-limited access ends by the clock, whether or not a refresh has
	// removed the Connection yet.
	if b.connection.GrantExpired(now) {
		return connectionAuthorizationDecision{
			code: codeAccessExpired, reason: agentapi.AccessExpired, status: http.StatusForbidden,
			message: "This Workflow's access to the Connection has expired. To ask a member to renew it, send the JSON in details.request unchanged to POST " + requestsURL + ".",
		}
	}
	// A policy this client cannot read is never enforced in part, and an AWS
	// Connection is never used without its secret guard.
	if failure := b.connection.AccessPolicyFailure(); failure == agentapi.ProviderRulesMissing {
		return connectionAuthorizationDecision{
			code: codeProviderRulesMissing, reason: failure, status: http.StatusForbidden,
			message: "The Phase Console did not send the secret guard for this AWS Connection, so Phase does not use it. Update the Phase Console.",
		}
	} else if failure == agentapi.SecretGuardUnsupported {
		return connectionAuthorizationDecision{
			code: codeConnectionUnsupported, reason: failure, status: http.StatusForbidden,
			message: "This Phase CLI cannot apply this Connection's secret guard, so it does not use the Connection. Update the Phase CLI.",
		}
	} else if failure == agentapi.WhenAbsentUnsupported {
		return connectionAuthorizationDecision{
			code: codeConnectionUnsupported, reason: failure, status: http.StatusForbidden,
			message: "This Phase CLI does not know how this Connection asks it to treat a request that carries no credential, so it does not use the Connection. Update the Phase CLI.",
		}
	} else if failure == agentapi.EnvironmentBindingsUnsupported {
		return connectionAuthorizationDecision{
			code: codeConnectionUnsupported, reason: failure, status: http.StatusForbidden,
			message: "This Phase CLI cannot read how the Phase Console sets up this Connection's environment, so it does not use the Connection. Update the Phase CLI.",
		}
	} else if failure != "" {
		return connectionAuthorizationDecision{
			code: codeAccessPolicyUnsupported, reason: failure, status: http.StatusForbidden,
			message: "This Phase CLI cannot enforce the access policy on the Connection. Update the Phase CLI.",
		}
	}
	authorization := b.connection.Authorization
	if validateConnectionAuthorization(authorization) == nil {
		return connectionAuthorizationDecision{allowed: true, reason: "connection_allowed"}
	}
	return connectionAuthorizationDecision{
		code: "agent_connection_denied", reason: "connection_denied",
		message: "This Agent is not authorized to use the connection.", status: http.StatusForbidden,
	}
}

func (s *runtimeState) fail(err error) {
	if err == nil {
		err = errors.New("Agent proxy stopped")
	}
	s.once.Do(func() {
		s.mu.Lock()
		s.healthy = false
		s.notifyLocked()
		s.mu.Unlock()
		s.fatal <- err
	})
}

func (s *runtimeState) authenticateRuntimeCapability(value string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.availabilityLocked() != nil {
		return false
	}
	expected := s.runtimeCapability.Reveal()
	return expected != "" && len(value) == len(expected) && subtle.ConstantTimeCompare([]byte(value), []byte(expected)) == 1
}

func (s *runtimeState) availability() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.availabilityLocked()
}

// availabilityLocked says whether the proxy may serve: its configuration was
// validated by the last refresh that decided so. Time alone never ends it;
// the proxy runs until its command ends or the Console says its access is
// revoked.
func (s *runtimeState) availabilityLocked() error {
	if !s.healthy {
		return errors.New("Agent proxy configuration is not currently validated")
	}
	return nil
}

func (s *runtimeState) findBinding(host string, port int, requestPath string, selection ...string) (*binding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched *binding
	for _, candidate := range s.bindings {
		if len(selection) > 0 && selection[0] != "" && candidate.connection.ConnectionID != selection[0] {
			continue
		}
		if candidate.connection.Protocol != "http" {
			continue
		}
		for _, rule := range candidate.connection.Hosts {
			if phaseproxy.MatchHostRule(rule, host, port, requestPath) {
				if matched != nil && matched.connection.GrantID != candidate.connection.GrantID {
					return nil, errors.New("multiple Agent bindings match this request")
				}
				matched = candidate
				break
			}
		}
	}
	return matched, nil
}

func (s *runtimeState) hasBoundHost(host string, port int, selection ...string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	grant := ""
	for _, candidate := range s.bindings {
		if len(selection) > 0 && selection[0] != "" && candidate.connection.ConnectionID != selection[0] {
			continue
		}
		if candidate.connection.Protocol != "http" {
			continue
		}
		for _, rule := range candidate.connection.Hosts {
			if phaseproxy.MatchHostOnly(rule, host, port) {
				if grant != "" && grant != candidate.connection.GrantID {
					return false, errors.New("multiple Agent bindings match this host")
				}
				grant = candidate.connection.GrantID
				break
			}
		}
	}
	return grant != "", nil
}

func (s *runtimeState) protocolBindings(protocol string) []*binding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*binding, 0)
	for _, candidate := range s.bindings {
		if candidate.connection.Protocol == protocol {
			connection := candidate.connection
			connection.SecretMaterial = agentapi.SecretMaterial{}
			result = append(result, &binding{connection: connection})
		}
	}
	return result
}

type protocolBindingSnapshot struct {
	binding    *binding
	generation int
	releaseOne *sync.Once
}

func newProtocolBindingSnapshot(candidate *binding, generation int) protocolBindingSnapshot {
	connection := candidate.connection
	connection.SecretMaterial = candidate.connection.SecretMaterial.Copy()
	return protocolBindingSnapshot{
		binding: &binding{connection: connection}, generation: generation, releaseOne: &sync.Once{},
	}
}

func (snapshot protocolBindingSnapshot) release() {
	if snapshot.binding == nil || snapshot.releaseOne == nil {
		return
	}
	snapshot.releaseOne.Do(func() {
		snapshot.binding.connection.SecretMaterial.Destroy()
	})
}

func (s *runtimeState) protocolBinding(grantID, protocol string) (protocolBindingSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.availabilityLocked(); err != nil {
		return protocolBindingSnapshot{}, err
	}
	for _, candidate := range s.bindings {
		if candidate.connection.GrantID != grantID {
			continue
		}
		if candidate.connection.Protocol != protocol {
			return protocolBindingSnapshot{}, errors.New("Agent protocol binding changed")
		}
		return newProtocolBindingSnapshot(candidate, s.generation), nil
	}
	return protocolBindingSnapshot{}, errors.New("Agent protocol binding is unavailable")
}

func (s *runtimeState) snapshotForBinding(binding *binding, protocol string) (protocolBindingSnapshot, error) {
	if binding == nil {
		return protocolBindingSnapshot{}, errors.New("Agent binding is unavailable")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.availabilityLocked(); err != nil {
		return protocolBindingSnapshot{}, err
	}
	for _, candidate := range s.bindings {
		if candidate != binding {
			continue
		}
		if candidate.connection.Protocol != protocol {
			return protocolBindingSnapshot{}, errors.New("Agent binding is unavailable")
		}
		return newProtocolBindingSnapshot(candidate, s.generation), nil
	}
	return protocolBindingSnapshot{}, errors.New("Agent binding changed")
}

func (s *runtimeState) validateProtocolBinding(snapshot protocolBindingSnapshot) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.availabilityLocked(); err != nil {
		return err
	}
	if snapshot.binding == nil || snapshot.generation != s.generation {
		return errors.New("Agent protocol binding changed")
	}
	for _, candidate := range s.bindings {
		if candidate.connection.GrantID == snapshot.binding.connection.GrantID &&
			candidate.connection.ConnectionID == snapshot.binding.connection.ConnectionID &&
			candidate.connection.CredentialID == snapshot.binding.connection.CredentialID {
			if !candidate.authorizationDecision(time.Now()).allowed {
				return errors.New("Agent connection authorization is unavailable")
			}
			return nil
		}
	}
	return errors.New("Agent protocol binding is unavailable")
}

func (s *runtimeState) changeSignal() <-chan struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.changed
}

func (s *runtimeState) notifyLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *runtimeState) replaceConfig(config *agentapi.RuntimeConfig) error {
	if config == nil || config.Run != s.envelope.Run {
		return errors.New("Agent config refresh returned the config of another run")
	}
	bindings, err := parseBindings(config.Connections)
	if err != nil {
		return err
	}
	if err := agentapi.ValidateAgentVisibleEnvironment(config.ConfigEnv, config.Connections); err != nil {
		for _, fresh := range bindings {
			fresh.connection.SecretMaterial.Destroy()
		}
		return err
	}
	s.mu.Lock()
	if config.ConfigGeneration < s.generation {
		s.mu.Unlock()
		for _, fresh := range bindings {
			fresh.connection.SecretMaterial.Destroy()
		}
		return errors.New("Agent config refresh returned a stale generation")
	}
	change := classifyConfigChange(s.bindings, bindings, s.configEnv, config.ConfigEnv)
	// Routing can still reach the Agent's environment: a host may fall under
	// an inherited NO_PROXY entry, and a removal may free a variable name for
	// another Connection. The engine compiles the environment to find out.
	if !change.reprovision && change.reshaped && s.environmentHolds != nil && !s.environmentHolds(config) {
		change.reprovision = true
	}
	if change.reprovision {
		s.mu.Unlock()
		for _, fresh := range bindings {
			fresh.connection.SecretMaterial.Destroy()
		}
		return fmt.Errorf("%w: Agent-visible decoys, identifiers, adapters, or environment changed", airuntime.ErrSessionReprovisionRequired)
	}
	for _, removed := range change.removed {
		if s.retiredEnvironment == nil {
			s.retiredEnvironment = make(map[string]string)
		}
		for name, value := range removed.connection.ConfigEnv {
			s.retiredEnvironment[name] = value
		}
		for name, value := range removed.connection.AgentEnv.Clone() {
			s.retiredEnvironment[name] = value
		}
	}
	oldBindings := s.bindings
	s.bindings = bindings
	s.expired = append([]agentapi.ExpiredConnection(nil), config.ExpiredConnections...)
	s.apps = append([]agentapi.AppConnection(nil), config.AppConnections...)
	s.generation = config.ConfigGeneration
	s.configEnv = cloneStringMap(config.ConfigEnv)
	s.healthy = true
	leakSettings := s.leakSettings
	s.notifyLocked()
	s.mu.Unlock()
	// A setting changed in the Console takes effect without the tool starting again.
	if leakSettings != nil {
		leakSettings(config.LeakProtection)
	}
	s.decoys.remember(config.Connections)
	for _, old := range oldBindings {
		old.connection.SecretMaterial.Destroy()
	}
	return nil
}

// refreshConfig serializes every backend config fetch and application. This
// prevents the monitor, POST /v1/refresh, and request waiter from
// racing generations or applying older configuration after newer state.
func (s *runtimeState) refreshConfig(ctx context.Context) (*agentapi.RuntimeConfig, error) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	// A running proxy says so: a Connection granted since that this client
	// cannot enforce is then left out, and the rest keep working.
	envelope := s.envelope
	envelope.Refresh = true
	config, err := s.client.FetchConfig(ctx, envelope)
	if err != nil {
		return nil, err
	}
	if err := s.replaceConfig(config); err != nil {
		return config, fmt.Errorf("%w: %w", errRefreshedConfigRejected, err)
	}
	return config, nil
}

func (s *runtimeState) statusConnections(now time.Time) []remoteapi.StatusConnection {
	s.mu.RLock()
	defer s.mu.RUnlock()

	connections := make([]remoteapi.StatusConnection, 0, len(s.bindings))
	for _, candidate := range s.bindings {
		connections = append(connections, remoteapi.StatusConnection{
			ConnectionID:       candidate.connection.ConnectionID,
			Name:               candidate.connection.ConnectionName,
			CredentialID:       candidate.connection.CredentialID,
			CredentialName:     candidate.connection.CredentialName,
			CredentialProvider: candidate.connection.CredentialProvider,
			CredentialRevision: candidate.connection.CredentialRevision,
			ServiceType:        candidate.connection.ServiceType,
			Protocol:           candidate.connection.Protocol,
			State:              candidate.printableState(now),
			StateReason:        candidate.stateReason(now),
			ExpiresAt:          candidate.connection.CredentialExpiresAt,
			GrantExpiresAt:     candidate.connection.GrantExpiresAt,
		})
	}
	for _, app := range s.apps {
		state, reason := appConnectionState(app, now)
		connections = append(connections, remoteapi.StatusConnection{
			ConnectionID: app.ConnectionID, Name: app.ConnectionName, ServiceType: agentapi.PhaseAppServiceType,
			State: state, StateReason: reason, GrantExpiresAt: app.GrantExpiresAt, AppScope: appScope(app),
		})
	}
	return connections
}

// appConnectionState is active until the grant's time limit passes. The
// Console decides every secrets call itself, so nothing else can make an app
// Connection unavailable here.
func appConnectionState(app agentapi.AppConnection, now time.Time) (string, string) {
	if app.GrantExpiresAt != nil && !app.GrantExpiresAt.After(now) {
		return "expired", agentapi.AccessExpired
	}
	return "active", ""
}

func appScope(app agentapi.AppConnection) remoteapi.AppScope {
	reference := app.App
	return remoteapi.AppScope{App: &reference, Environments: app.Environments, Access: app.Access}
}

// printableState is the state of a Connection in this proxy: ready, expired
// (the credential expiry or the grant's time limit passed) or unavailable (not
// authorized, a policy this client cannot enforce, or a sealed value that
// could not be opened).
func (b *binding) printableState(now time.Time) string {
	decision := b.authorizationDecision(now)
	switch {
	case decision.code == "agent_credential_expired" || decision.code == codeAccessExpired:
		return "expired"
	case !decision.allowed || b.connection.MaterialUnavailable():
		return "unavailable"
	default:
		return "ready"
	}
}

// stateReason says why a Connection is not ready, when the proxy can name it.
func (b *binding) stateReason(now time.Time) string {
	switch {
	case b.connection.GrantExpired(now):
		return agentapi.AccessExpired
	case b.connection.AccessPolicyFailure() != "":
		return b.connection.AccessPolicyFailure()
	default:
		return b.connection.MaterialFailure()
	}
}

// configChange says how a refreshed configuration relates to the running one.
type configChange struct {
	// reprovision: the proxy must be started again, because what the Agent
	// process was given changed or a packaged service changed shape.
	reprovision bool
	// reshaped: custom HTTP Connections changed their routing or injections,
	// were removed, or were added without exporting anything, with the
	// Agent-visible environment left as it was.
	reshaped bool
	removed  []*binding
}

// classifyConfigChange keeps the rule that a running process can never be
// handed a different environment: any change to identifiers, decoys, exported
// variables, or a new grant, needs a fresh start of the proxy. Packaged services also
// recycle when their hosts, configuration or injection change. A custom HTTP
// Connection is built to be reshaped by approved requests, so its hosts,
// definition, injections and plain-HTTP setting may change, and its grant may
// go away, while the proxy keeps running. One that exports nothing may also
// be added: the Agent's processes are given nothing new, the proxy only starts
// serving it.
//
// A Connection's access policy, the grant's temporary allows, the provider's
// secret guard, the grant's time limit and the list of expired Connections are
// deliberately not compared: none of them is visible to the Agent's processes,
// the proxy alone enforces them, so they always apply in place.
func classifyConfigChange(oldBindings, newBindings []*binding, oldConfigEnv, newConfigEnv map[string]string) configChange {
	if !equalStringMap(oldConfigEnv, newConfigEnv) {
		return configChange{reprovision: true}
	}
	oldByGrant := make(map[string]*binding, len(oldBindings))
	for _, candidate := range oldBindings {
		oldByGrant[candidate.connection.GrantID] = candidate
	}
	var change configChange
	kept := make(map[string]struct{}, len(newBindings))
	for _, fresh := range newBindings {
		old := oldByGrant[fresh.connection.GrantID]
		if old == nil {
			if !exportsNothing(fresh.connection) {
				return configChange{reprovision: true}
			}
			change.reshaped = true
			continue
		}
		kept[fresh.connection.GrantID] = struct{}{}
		left, right := old.connection, fresh.connection
		if left.ConnectionID != right.ConnectionID || left.CredentialID != right.CredentialID ||
			left.Protocol != right.Protocol || left.ServiceType != right.ServiceType || left.CredentialProvider != right.CredentialProvider || !reflect.DeepEqual(left.ConfigEnv, right.ConfigEnv) ||
			!equalStringMap(left.Identifiers, right.Identifiers) || !equalStringMap(left.DecoyMaterial, right.DecoyMaterial) ||
			!equalStringMap(left.AgentEnv.Clone(), right.AgentEnv.Clone()) ||
			!reflect.DeepEqual(left.EnvironmentBindings, right.EnvironmentBindings) ||
			!equalNames(left.CredentialEnvironment, right.CredentialEnvironment) {
			return configChange{reprovision: true}
		}
		if !reflect.DeepEqual(left.Hosts, right.Hosts) || !reflect.DeepEqual(left.ConnectionConfig, right.ConnectionConfig) ||
			!reflect.DeepEqual(left.Injection, right.Injection) || !equalInjections(left.Injections, right.Injections) ||
			left.AllowPlainHTTP != right.AllowPlainHTTP {
			if right.ServiceType != agentapi.CustomHTTPServiceType {
				return configChange{reprovision: true}
			}
			change.reshaped = true
		}
	}
	for _, old := range oldBindings {
		if _, present := kept[old.connection.GrantID]; present {
			continue
		}
		if old.connection.ServiceType != agentapi.CustomHTTPServiceType {
			return configChange{reprovision: true}
		}
		change.reshaped = true
		change.removed = append(change.removed, old)
	}
	return change
}

// exportsNothing reports whether a custom HTTP Connection contributes no
// variable to the Agent's process environment.
func exportsNothing(connection agentapi.Connection) bool {
	return connection.ServiceType == agentapi.CustomHTTPServiceType && connection.Protocol == "http" &&
		len(connection.ConfigEnv) == 0 && len(connection.AgentEnv.Clone()) == 0 && len(connection.EnvironmentBindings) == 0 &&
		len(connection.CredentialEnvironment) == 0
}

// equalNames compares two credential environment lists as sets of names: the
// exported list is sorted and de-duplicated, so order means nothing.
func equalNames(left, right []string) bool {
	set := func(names []string) map[string]struct{} {
		result := make(map[string]struct{}, len(names))
		for _, name := range names {
			result[name] = struct{}{}
		}
		return result
	}
	return reflect.DeepEqual(set(left), set(right))
}

// equalInjections treats an absent list and an empty one alike, since both
// mean the Connection uses its single injection.
func equalInjections(left, right []agentapi.Injection) bool {
	return (len(left) == 0 && len(right) == 0) || reflect.DeepEqual(left, right)
}

func cloneStringMap(values map[string]string) map[string]string {
	result := make(map[string]string, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}

func equalStringMap(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

// setEnvironmentCheck is called once by the engine, before it serves traffic.
func (s *runtimeState) setEnvironmentCheck(holds func(*agentapi.RuntimeConfig) bool) {
	s.mu.Lock()
	s.environmentHolds = holds
	s.mu.Unlock()
}

// setLeakSettings is called once by the engine, before it serves traffic.
func (s *runtimeState) setLeakSettings(take func(*agentapi.RuntimeLeakProtection)) {
	s.mu.Lock()
	s.leakSettings = take
	s.mu.Unlock()
}

// retiredEnvironmentValue returns what a removed custom Connection exported
// under name, if anything.
func (s *runtimeState) retiredEnvironmentValue(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	value, retired := s.retiredEnvironment[name]
	return value, retired
}

func (s *runtimeState) setUnhealthy() {
	s.mu.Lock()
	s.healthy = false
	s.notifyLocked()
	s.mu.Unlock()
}

func (s *runtimeState) hasBindingTarget(grantID, connectionID, credentialID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, candidate := range s.bindings {
		if candidate.connection.GrantID == grantID &&
			candidate.connection.ConnectionID == connectionID &&
			candidate.connection.CredentialID == credentialID {
			return true
		}
	}
	return false
}

// eventSecrets is everything that must not appear in text the Agent supplied
// or may read back: the proxy's password, every decoy and every live
// Connection value.
func (s *runtimeState) eventSecrets() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append(s.issuedSecretsLocked(), s.liveNonIdentifierSecretsLocked()...)
}

// issuedSecrets is what the Console and the proxy issued for this start: the
// proxy's password and every decoy. They are long random values, so finding
// one inside a proxy-written field is never a coincidence.
func (s *runtimeState) issuedSecrets() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.issuedSecretsLocked()
}

func (s *runtimeState) issuedSecretsLocked() []string {
	values := []string{s.runtimeCapability.Reveal()}
	for _, binding := range s.bindings {
		for _, value := range binding.connection.DecoyMaterial {
			if value != "" {
				values = append(values, value)
			}
		}
	}
	return values
}

// readTripwireSecrets is what a control read is refused for when its payload
// contains it anywhere: everything issued, and the live values of packaged
// Connections. A custom Connection's value is chosen by a member and can
// coincide with ordinary words of a payload, so it is not compared with a
// whole payload: customLiveValues lists those values by Connection, to be
// compared with that Connection's own description and with text the Agent
// supplied.
func (s *runtimeState) readTripwireSecrets() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	packaged := make([]agentapi.Connection, 0, len(s.bindings))
	for _, binding := range s.bindings {
		if binding.connection.ServiceType != agentapi.CustomHTTPServiceType {
			packaged = append(packaged, binding.connection)
		}
	}
	return append(s.issuedSecretsLocked(), agentapi.ProxyOnlyCredentialValues(packaged)...)
}

func (s *runtimeState) customLiveValues() map[string][]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	values := make(map[string][]string)
	for _, binding := range s.bindings {
		if binding.connection.ServiceType != agentapi.CustomHTTPServiceType {
			continue
		}
		if live := agentapi.ProxyOnlyCredentialValues([]agentapi.Connection{binding.connection}); len(live) > 0 {
			values[binding.connection.ConnectionID] = live
		}
	}
	return values
}

func (s *runtimeState) manifestForbiddenSecrets() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	values := []string{s.runtimeCapability.Reveal()}
	return append(values, s.liveNonIdentifierSecretsLocked()...)
}

func (s *runtimeState) manifestPayloadForbiddenSecrets() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.liveNonIdentifierSecretsLocked()
}

func (s *runtimeState) liveNonIdentifierSecretsLocked() []string {
	connections := make([]agentapi.Connection, 0, len(s.bindings))
	for _, binding := range s.bindings {
		connections = append(connections, binding.connection)
	}
	return agentapi.ProxyOnlyCredentialValues(connections)
}

// discover is what the proxy tells an Agent about the config it holds: every
// Connection without its live value, and the Workflow's app and expired
// Connections. Nothing is asked of the Console for it; callers refresh first.
func (s *runtimeState) discover() (*agentapi.DiscoverResponse, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	response := &agentapi.DiscoverResponse{
		SchemaVersion: agentapi.SchemaVersion, ConfigGeneration: s.generation, ConfigEnv: cloneStringMap(s.configEnv),
		Connections:        make([]agentapi.DiscoverConnection, 0, len(s.bindings)),
		ExpiredConnections: append([]agentapi.ExpiredConnection(nil), s.expired...),
		AppConnections:     append([]agentapi.AppConnection(nil), s.apps...),
	}
	for _, candidate := range s.bindings {
		connection, err := candidate.connection.Discover()
		if err != nil {
			return nil, err
		}
		response.Connections = append(response.Connections, connection)
	}
	return response, nil
}

func (s *runtimeState) destroy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, binding := range s.bindings {
		binding.connection.SecretMaterial.Destroy()
	}
	s.bindings = nil
	s.runtimeCapability = ""
}

func requestAuthority(req *http.Request) (string, int, error) {
	if req == nil || req.URL == nil || req.URL.User != nil {
		return "", 0, errors.New("invalid proxy request")
	}
	defaultPort := 80
	if strings.EqualFold(req.URL.Scheme, "https") {
		defaultPort = 443
	}
	authority := req.URL.Host
	if authority == "" {
		authority = req.Host
	}
	return phaseproxy.ParseAuthority(authority, defaultPort)
}
