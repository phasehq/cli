package airuntime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/pkg/ai"
	"github.com/phasehq/cli/pkg/config"
	"github.com/phasehq/cli/pkg/keyring"
	"github.com/phasehq/cli/pkg/proxy"
	"github.com/phasehq/cli/pkg/version"
)

var ErrProxyEngineNotReady = errors.New("the Phase AI proxy engine is not available in this build; the Console calls are ready, but no traffic will be proxied")

var (
	ErrSessionReprovisionRequired = errors.New("the Phase AI session must be re-provisioned")
	ErrAuthenticationRequired     = errors.New("Phase login is invalid or no longer active; authenticate with a current token using phase auth --mode token")
	// ErrAccessRevoked ends a running proxy for good: the Console answered a
	// config fetch with HTTP 401 or the code agent_access_revoked. Nothing
	// retries it; a person has to restore the access or sign in again.
	ErrAccessRevoked = errors.New("Phase stopped the Phase AI proxy because its access was revoked: the Agent or its Workflow was disabled or deleted, the token was deleted or has expired, or the login is no longer valid. Check the Agent in the Phase Console, or sign in again with phase auth, then start again")
)

// AccessRevokedCode is the Console's error code for a caller whose access is
// gone. It always comes with HTTP 401, and either one is final.
const AccessRevokedCode = "agent_access_revoked"

// AccessRevoked reports whether the Console's answer says this caller's
// access is gone: HTTP 401, or the code agent_access_revoked.
func AccessRevoked(err error) bool {
	var apiErr *agentapi.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusUnauthorized || apiErr.Code == AccessRevokedCode
}

type Engine interface {
	Ready() error
	Capabilities() EngineCapabilities
	Serve(context.Context, *ProxySession) error
	Run(context.Context, *ProxySession, []string) error
}

type EngineCapabilities struct {
	Protocols        []string
	InjectionActions []string
	// Features are the optional runtime capabilities the engine implements.
	Features []string
}

type UnavailableEngine struct{}

func (UnavailableEngine) Ready() error                               { return ErrProxyEngineNotReady }
func (UnavailableEngine) Capabilities() EngineCapabilities           { return EngineCapabilities{} }
func (UnavailableEngine) Serve(context.Context, *ProxySession) error { return ErrProxyEngineNotReady }
func (UnavailableEngine) Run(context.Context, *ProxySession, []string) error {
	return ErrProxyEngineNotReady
}

type Runtime struct {
	Client       *agentapi.Client
	WorkflowID   string
	HarnessLabel string
	CAStore      proxy.CAStore

	// nameless says the first config fetched named nobody: see identify.
	identified sync.Once
	nameless   bool
}

// ProxySession is one start of the proxy: the config the Console sent for it,
// and the envelope every later Console call of that start carries.
type ProxySession struct {
	Config *agentapi.RuntimeConfig
	// Envelope names the Workflow, this client and the run. The Console keeps
	// nothing for the run: the proxy sends the envelope with each call.
	Envelope agentapi.RuntimeEnvelope
	Client   *agentapi.Client
	CA       *proxy.CA
	CAPaths  proxy.CAPaths
	// Inventory is where the proxy keeps its leak protection inventory
	// across restarts: beside the CA. Nil keeps it in memory.
	Inventory *proxy.InventoryStore
	// Identity is whose proxy this is, as the config the Console sent for its
	// start said: the tenant and the login, never a token. Zero when it did not.
	Identity proxy.InventoryIdentity
	// HarnessLabel names the one AI tool this session's proxy serves, as
	// phase ai run and phase ai exec resolve it. It is empty for a proxy that
	// serves whatever harness reaches it, such as the hook-managed daemon.
	HarnessLabel string
	// ReadHosts are the hosts the proxy reads for leak protection, as the
	// engine names them. Like a Connection's own hosts they must reach the
	// proxy, so an inherited NO_PROXY entry that covers one is dropped.
	ReadHosts []string
	// RunEnvironmentFile is the file the command this proxy was started for
	// loads its current environment from, as the engine names it. The compiled
	// environment names it in proxy.RunEnvironmentKey. Empty for a proxy that
	// runs no command.
	RunEnvironmentFile string
	// Renew fetches the config again and returns the session of the proxy's
	// next start under a command that is still running: the same login, CA
	// and inventory, with a run label of its own. Only a session started for
	// a command has it.
	Renew func(context.Context) (*ProxySession, error)
}

func New(workflowOverride string) (*Runtime, error) {
	aiConfig := config.LoadAIConfig()
	if aiConfig == nil || !aiConfig.Enabled {
		return nil, errors.New("Phase AI mode is disabled; a user must run phase ai enable")
	}
	// One look at the login for the whole start: the host and the token are
	// one account's, and who that is comes from the config the Console sends.
	login, err := activeLogin()
	if err != nil {
		return nil, ErrAuthenticationRequired
	}
	client, err := clientForSavedLogin(login.Host, login.Token)
	if err != nil {
		return nil, err
	}
	if client.TokenType() == agentapi.TokenService {
		return nil, errors.New("Phase Service tokens cannot use phase ai; use a User or Agent token")
	}
	workflowID := workflowOverride
	if client.TokenType() == agentapi.TokenAgent {
		workflowID = ""
	} else if workflowID == "" {
		workflowID = aiConfig.DefaultWorkflowID
	}
	return &Runtime{Client: client, WorkflowID: workflowID}, nil
}

// activeLogin reads the login the runtime starts with; tests replace it.
var activeLogin = keyring.ActiveLogin

// configIdentity is whose config the Console says it sent: the config's
// organisation and principal, at the client's host. Zero when it names neither.
func configIdentity(client *agentapi.Client, config *agentapi.RuntimeConfig) proxy.InventoryIdentity {
	if client == nil || config == nil || config.Organisation == nil || config.Principal == nil {
		return proxy.InventoryIdentity{}
	}
	// A principal of another kind than the token's is not this client's login.
	if config.Principal.Type != client.TokenType().IdentityKind() {
		return proxy.InventoryIdentity{}
	}
	return proxy.NewInventoryIdentity(client.Host(), config.Organisation.ID, config.Principal.Type, config.Principal.ID)
}

// identify is configIdentity for this runtime's proxy, which serves one
// identity for its life: once a first config named nobody, every later one does.
func (r *Runtime) identify(config *agentapi.RuntimeConfig) proxy.InventoryIdentity {
	identity := configIdentity(r.Client, config)
	r.identified.Do(func() { r.nameless = !identity.Known() })
	if r.nameless {
		return proxy.InventoryIdentity{}
	}
	return identity
}

// NewForUp builds the runtime for `phase up`. It's a network feature, so it doesn't
// depend on the `phase ai enable` setup, and it takes the same logins `phase ai run`
// does: an Agent token, or a user login with a Workflow.
func NewForUp(workflowOverride string) (*Runtime, error) {
	// One look at the login, as New takes it: the host and the token are one
	// account's, and who that is comes from the config the Console sends.
	login, err := activeLogin()
	if err != nil {
		return nil, ErrAuthenticationRequired
	}
	client, err := clientForSavedLogin(login.Host, login.Token)
	if err != nil {
		return nil, err
	}
	if client.TokenType() == agentapi.TokenService {
		return nil, errors.New("Phase Service tokens cannot use phase up; use a User or Agent token")
	}
	workflowID := workflowOverride
	if client.TokenType() == agentapi.TokenAgent {
		workflowID = ""
	} else if workflowID == "" {
		if aiConfig := config.LoadAIConfig(); aiConfig != nil {
			workflowID = aiConfig.DefaultWorkflowID
		}
	}
	return &Runtime{Client: client, WorkflowID: workflowID, HarnessLabel: "phase up"}, nil
}

func clientForSavedLogin(host, token string) (*agentapi.Client, error) {
	if _, _, err := agentapi.ParseDurableToken(token); err != nil {
		return nil, ErrAuthenticationRequired
	}
	client, err := agentapi.NewClient(host, token, nil)
	if err != nil {
		return nil, ErrAuthenticationRequired
	}
	return client, nil
}

// start makes the envelope of one start of the proxy, with a run label of its
// own, and fetches the first config with it. The same envelope goes with
// every later Console call of that start; nothing is opened at the Console,
// so nothing is closed there when the proxy stops.
func (r *Runtime) start(ctx context.Context, capabilities EngineCapabilities) (*agentapi.RuntimeConfig, agentapi.RuntimeEnvelope, error) {
	if r.Client == nil {
		return nil, agentapi.RuntimeEnvelope{}, errors.New("Phase AI runtime client is unavailable")
	}
	if r.Client.TokenType() == agentapi.TokenService {
		return nil, agentapi.RuntimeEnvelope{}, errors.New("Phase Service tokens cannot use phase ai; use a User or Agent token")
	}
	if r.Client.TokenType() != agentapi.TokenAgent && r.WorkflowID == "" {
		return nil, agentapi.RuntimeEnvelope{}, errors.New("an Agent Workflow is required; pass --workflow or set one with phase ai enable --workflow")
	}
	run, err := agentapi.NewRunLabel()
	if err != nil {
		return nil, agentapi.RuntimeEnvelope{}, err
	}
	harnessLabel := r.HarnessLabel
	if harnessLabel == "" {
		harnessLabel = ai.DetectAIAgent()
	}
	envelope := agentapi.RuntimeEnvelope{
		SchemaVersion: agentapi.SchemaVersion,
		WorkflowID:    r.WorkflowID,
		Run:           run,
		HarnessLabel:  harnessLabel,
		Client: agentapi.ClientCapabilities{
			Name:                    "phase-cli",
			Version:                 version.Version,
			SupportedSchemaVersions: []int{agentapi.SchemaVersion},
			Protocols:               append([]string(nil), capabilities.Protocols...),
			InjectionActions:        append([]string(nil), capabilities.InjectionActions...),
			Features:                advertisedFeatures(capabilities.Features, r.Client),
		},
	}
	config, err := r.Client.FetchConfig(ctx, envelope)
	if err != nil {
		if AccessRevoked(err) {
			return nil, agentapi.RuntimeEnvelope{}, ErrAuthenticationRequired
		}
		return nil, agentapi.RuntimeEnvelope{}, err
	}
	return config, envelope, nil
}

// advertisedFeatures is what the client tells the Console it can do with
// every runtime call. Opening sealed material needs the Agent key, which can be rebuilt
// only from an Agent token, so a User or Service Account login never lists it
// and keeps receiving values the Console resolved.
func advertisedFeatures(engineFeatures []string, client *agentapi.Client) []string {
	features := make([]string, 0, len(engineFeatures))
	for _, feature := range engineFeatures {
		if feature == agentapi.FeatureSealedMaterial && !client.CanOpenSealedMaterial() {
			continue
		}
		features = append(features, feature)
	}
	return features
}

// ServeManaged runs one start of the proxy and returns what ended it, as it
// is. Hook-owned daemons use this entry point to drain one proxy engine
// completely before starting a successor in the same supervising process.
// Run and Exec do not return while their command runs: the engine starts the
// proxy again under it, with the session Renew gives it.
func (r *Runtime) ServeManaged(ctx context.Context, engine Engine) error {
	return r.withSession(ctx, engine, nil)
}

// Run starts an Agent harness behind the proxy and returns when the harness
// has ended. A config that changes what the harness was given does not end
// it: see ProxySession.Renew.
func (r *Runtime) Run(ctx context.Context, engine Engine, command []string) error {
	if len(command) == 0 {
		return errors.New("an Agent harness command is required")
	}
	if r.HarnessLabel == "" {
		r.HarnessLabel = ai.DetectAIAgentCommand(command)
	}
	return r.withSession(ctx, engine, command)
}

// Exec runs one command behind a proxy started for it. Unlike Run, it does
// not classify or prepare the command as an Agent harness; attribution is
// inherited only from the invoking harness environment.
func (r *Runtime) Exec(ctx context.Context, engine Engine, command []string) error {
	if len(command) == 0 {
		return errors.New("a command is required")
	}
	if r.HarnessLabel == "" {
		r.HarnessLabel = ai.DetectAIAgent()
	}
	return r.withSession(ctx, engine, command)
}

func (r *Runtime) withSession(ctx context.Context, engine Engine, command []string) error {
	if engine == nil {
		engine = UnavailableEngine{}
	}
	// Readiness is deliberately checked before fetching a config. An unavailable
	// engine must not resolve live credentials it cannot safely proxy.
	if err := engine.Ready(); err != nil {
		return err
	}
	config, envelope, err := r.start(ctx, engine.Capabilities())
	if err != nil {
		return err
	}
	// held is the config of the proxy's current start. A command's proxy may
	// be started again with another, which then takes its place here.
	held := config
	defer func() { destroySecretMaterial(held) }()
	if err := agentapi.ValidateAgentVisibleEnvironment(config.ConfigEnv, config.Connections); err != nil {
		return fmt.Errorf("reject unsafe Agent environment: %w", err)
	}

	caStore := r.CAStore
	ca, paths, err := caStore.Ensure()
	if err != nil {
		return err
	}
	session := func(config *agentapi.RuntimeConfig, envelope agentapi.RuntimeEnvelope) *ProxySession {
		// The inventory is the config's tenant's: the proxy opens no other.
		identity := r.identify(config)
		return &ProxySession{Config: config, Envelope: envelope, Client: r.Client, CA: ca, CAPaths: paths,
			Inventory: &proxy.InventoryStore{Directory: caStore.Directory, Keyring: caStore.Keyring, Tenant: identity.Tenant}, Identity: identity}
	}
	proxySession := session(config, envelope)
	if command == nil {
		return engine.Serve(ctx, proxySession)
	}
	// Only a proxy started for one command knows whose traffic it carries.
	proxySession.HarnessLabel = r.HarnessLabel
	// The command trusts the CA it was started with and cannot be handed
	// another, so every later start of its proxy keeps this one.
	var renew func(context.Context) (*ProxySession, error)
	renew = func(ctx context.Context) (*ProxySession, error) {
		config, envelope, err := r.start(ctx, engine.Capabilities())
		if errors.Is(err, ErrAuthenticationRequired) {
			// This proxy was running: its access is gone, as a refresh would
			// have found.
			return nil, ErrAccessRevoked
		}
		if err != nil {
			return nil, err
		}
		if err := agentapi.ValidateAgentVisibleEnvironment(config.ConfigEnv, config.Connections); err != nil {
			destroySecretMaterial(config)
			return nil, fmt.Errorf("reject unsafe Agent environment: %w", err)
		}
		// The start that used the config before this one has ended.
		destroySecretMaterial(held)
		held = config
		next := session(config, envelope)
		next.HarnessLabel, next.Renew = r.HarnessLabel, renew
		return next, nil
	}
	proxySession.Renew = renew
	return engine.Run(ctx, proxySession, command)
}

func destroySecretMaterial(config *agentapi.RuntimeConfig) {
	for i := range config.Connections {
		config.Connections[i].SecretMaterial.Destroy()
	}
}

// CompileProcessEnvironment is the single config-to-process compiler used by
// phase ai run, phase ai exec and the hook daemons. It resolves only Phase-owned changes;
// ApplyProcessEnvironment is the separate child-launch boundary which retains
// unrelated inherited variables.
func (s *ProxySession) CompileProcessEnvironment(proxyURL string, base []string, adapterEnv map[string]string) (proxy.ProcessEnvironmentPlan, error) {
	inputs, err := s.environmentInputs()
	if err != nil {
		return proxy.ProcessEnvironmentPlan{}, err
	}
	return proxy.CompileProcessEnvironment(proxy.EnvironmentOptions{
		Base:                  base,
		ProxyURL:              proxyURL,
		CABundlePath:          s.CAPaths.Bundle,
		CABundleComplete:      s.CAPaths.BundleComplete,
		ConfigEnv:             inputs.configEnv,
		AgentEnv:              inputs.agentEnv,
		AdapterEnv:            adapterEnv,
		CredentialEnvironment: inputs.credentialEnvironment,
		ScopedTrustKeys:       inputs.scopedTrustKeys,
		EnvironmentBindings:   inputs.environmentBindings,
		ProxyRequiredHosts:    inputs.proxyRequiredHosts,
		RunEnvironmentFile:    s.RunEnvironmentFile,
	})
}

// ProviderProcessEnvironment is the value/unset portion sourced from the
// Console. The proxy keeps it to verify that a refreshed config still
// describes the exact environment compiled at process launch.
func (s *ProxySession) ProviderProcessEnvironment() (proxy.ProcessEnvironmentPlan, error) {
	inputs, err := s.environmentInputs()
	if err != nil {
		return proxy.ProcessEnvironmentPlan{}, err
	}
	return proxy.PlanResolvedProcessEnvironment(
		inputs.configEnv,
		inputs.agentEnv,
		inputs.environmentBindings,
		inputs.credentialEnvironment,
	)
}

type processEnvironmentInputs struct {
	configEnv map[string]string
	agentEnv  map[string]string
	// credentialEnvironment is the union of every Connection's
	// credentialEnvironment, including a Connection that is not the default
	// identity of its service: its provider's variables are still the proxy's.
	credentialEnvironment []string
	scopedTrustKeys       []string
	environmentBindings   []proxy.EnvironmentBinding
	proxyRequiredHosts    []string
}

func (s *ProxySession) environmentInputs() (processEnvironmentInputs, error) {
	if s == nil || s.Config == nil {
		return processEnvironmentInputs{}, errors.New("Agent proxy session is incomplete")
	}
	if err := agentapi.ValidateAgentVisibleEnvironment(s.Config.ConfigEnv, s.Config.Connections); err != nil {
		return processEnvironmentInputs{}, err
	}
	agentEnv := make(map[string]string)
	configEnv := make(map[string]string)
	for key, value := range s.Config.ConfigEnv {
		configEnv[key] = value
	}
	identityCount := make(map[string]int)
	for _, connection := range s.Config.Connections {
		identityCount[defaultIdentity(connection)]++
	}
	contested := contestedCustomEnvironmentNames(s.Config.Connections)
	credentialEnvironment := make([]string, 0)
	scopedTrustKeys := make([]string, 0)
	environmentBindings := make([]proxy.EnvironmentBinding, 0)
	exportedBindings := make([]exportedBinding, 0)
	proxyRequiredHosts := append(make([]string, 0), s.ReadHosts...)
	for _, connection := range s.Config.Connections {
		if err := agentapi.ValidateCredentialEnvironment(connection.CredentialEnvironment); err != nil {
			return processEnvironmentInputs{}, fmt.Errorf("Agent connection %s: %w", connection.ConnectionID, err)
		}
		credentialEnvironment = append(credentialEnvironment, connection.CredentialEnvironment...)
		scopedTrustKeys = append(scopedTrustKeys, proxy.ScopedTrustEnvironmentKeys(connection.PrimaryInjectionAction())...)
		for _, host := range connection.Hosts {
			proxyRequiredHosts = append(proxyRequiredHosts, host.Value)
		}
		if connection.ConfigEnv == nil {
			return processEnvironmentInputs{}, fmt.Errorf("Agent connection %s has no v1 configEnv", connection.ConnectionID)
		}
		if connection.EnvironmentBindings == nil {
			return processEnvironmentInputs{}, fmt.Errorf("Agent connection %s has no v1 environmentBindings", connection.ConnectionID)
		}
		// The proxy does not use a Connection whose bindings or whenAbsent are
		// newer than this client, so nothing it would export is set; its hosts
		// still go through the proxy.
		if connection.EnvironmentBindingsUnsupported() || connection.WhenAbsentUnsupported() {
			continue
		}
		if err := agentapi.ValidateResolvedEnvironmentBindings(
			connection.EnvironmentBindings,
			connection.Identifiers,
			connection.DecoyMaterial,
			connection.ConnectionConfig,
			connection.AgentEnv.Clone(),
			connection.ConfigEnv,
		); err != nil {
			return processEnvironmentInputs{}, fmt.Errorf("Agent connection %s: %w", connection.ConnectionID, err)
		}
		if identityCount[defaultIdentity(connection)] > 1 {
			continue // Explicit selection is required; never pick a default identity.
		}
		for key, value := range connection.ConfigEnv {
			if contested.claims(connection, key) {
				continue
			}
			configEnv[key] = value
		}
		for key, value := range connection.AgentEnv.Clone() {
			if contested.claims(connection, key) {
				continue
			}
			for existingKey, existingValue := range agentEnv {
				if strings.EqualFold(existingKey, key) {
					if existingValue != value {
						return processEnvironmentInputs{}, fmt.Errorf("Agent connections provide conflicting values for %s", key)
					}
					key = existingKey
					break
				}
			}
			agentEnv[key] = value
		}
		agentValues := connection.AgentEnv.Clone()
		for _, binding := range connection.EnvironmentBindings {
			if contested.claims(connection, binding.Name) {
				continue
			}
			exported := exportedBinding{
				binding: proxy.EnvironmentBinding{
					Name: binding.Name, Action: string(binding.Action), Source: string(binding.Source), SourceField: binding.SourceField,
				},
				value: connection.ConfigEnv[binding.Name],
			}
			if value, set := agentValues[binding.Name]; set {
				exported.value = value
			}
			// Two Connections may export one name the same way with the same
			// value. Anything else under one name is kept, and the plan
			// refuses it as a duplicate.
			if slices.Contains(exportedBindings, exported) {
				continue
			}
			exportedBindings = append(exportedBindings, exported)
			environmentBindings = append(environmentBindings, exported.binding)
		}
	}
	return processEnvironmentInputs{
		configEnv: configEnv, agentEnv: agentEnv, credentialEnvironment: credentialEnvironment, scopedTrustKeys: scopedTrustKeys,
		environmentBindings: environmentBindings, proxyRequiredHosts: proxyRequiredHosts,
	}, nil
}

// exportedBinding is one Connection's binding with the value it resolves to.
type exportedBinding struct {
	binding proxy.EnvironmentBinding
	value   string
}

// defaultIdentity groups the Connections that compete to be the default
// identity of one service. Packaged services compete per service type. Every
// custom HTTP Connection is a service of its own, so two of them only compete
// over an environment name they both use.
func defaultIdentity(connection agentapi.Connection) string {
	if connection.ServiceType == agentapi.CustomHTTPServiceType {
		return connection.ServiceType + ":" + connection.ConnectionID
	}
	return connection.ServiceType
}

// contestedEnvironmentNames holds the environment names, upper-cased, that
// more than one custom HTTP Connection would set to different values.
type contestedEnvironmentNames map[string]struct{}

func (c contestedEnvironmentNames) claims(connection agentapi.Connection, name string) bool {
	if connection.ServiceType != agentapi.CustomHTTPServiceType {
		return false
	}
	_, contested := c[strings.ToUpper(name)]
	return contested
}

// contestedCustomEnvironmentNames finds names that custom HTTP Connections
// disagree on. Such a name is left out of the default environment, like the
// default identity of a service with several Connections; the per-Connection
// environment still carries it.
func contestedCustomEnvironmentNames(connections []agentapi.Connection) contestedEnvironmentNames {
	values := make(map[string]string)
	contested := make(contestedEnvironmentNames)
	note := func(name, value string) {
		name = strings.ToUpper(name)
		if known, seen := values[name]; seen && known != value {
			contested[name] = struct{}{}
		}
		values[name] = value
	}
	for _, connection := range connections {
		if connection.ServiceType != agentapi.CustomHTTPServiceType {
			continue
		}
		for name, value := range connection.ConfigEnv {
			note(name, value)
		}
		for name, value := range connection.AgentEnv.Clone() {
			note(name, value)
		}
	}
	return contested
}
