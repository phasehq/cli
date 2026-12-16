package aiproxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
	"github.com/phasehq/cli/internal/remoteapi"
	"github.com/phasehq/cli/internal/tlskeylog"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

const (
	DefaultProxyListenAddress    = "127.0.0.1:9543"
	DefaultPostgresListenAddress = "127.0.0.1:9544"
)

type Endpoints struct {
	ProxyAddress       string
	ProxyURL           agentapi.SensitiveString
	PostgresAddress    string
	ProcessEnvironment phaseproxy.ProcessEnvironmentPlan
	// Connections is a printable summary of the proxy's Connections. It
	// carries no decoy, credential, host, or proxy material.
	Connections []EndpointConnection
}

type EndpointConnection struct {
	ConnectionID string `json:"connectionId"`
	Name         string `json:"name,omitempty"`
	ServiceType  string `json:"serviceType"`
	Protocol     string `json:"protocol"`
}

type Engine struct {
	ListenAddress         string
	Lockdown              bool
	ConnectionID          string
	RefreshInterval       time.Duration
	EventFlushInterval    time.Duration
	EventSpoolDirectory   string
	PostgresListenAddress string
	Transport             http.RoundTripper
	DialContext           func(context.Context, string, string) (net.Conn, error)
	Stdout                io.Writer
	Stderr                io.Writer
	OnStarted             func(Endpoints)
	UpstreamTLSConfig     *tls.Config
	// OnConnectionsChanged is called when the Connections of a running proxy
	// change where they go, with all of them as they now are. It lets a front end
	// that routes by host, such as phase up's tunnel, follow the proxy.
	OnConnectionsChanged func([]ConnectionHosts)
	// Harness says the command this proxy runs is an AI tool that was started
	// behind it, as phase ai run starts one: the tool's own model traffic then
	// goes through the proxy. It is not set for a single command run behind a
	// proxy, nor for a proxy that runs no command.
	Harness bool
	// RunEnvironmentFile is where the caller keeps the current environment
	// of the command Run starts, written from OnStarted at every start of the
	// proxy. The command is given the path in phaseproxy.RunEnvironmentKey.
	RunEnvironmentFile string
	// RestartBackoff is the first wait before the proxy is started again under
	// a running command after an attempt that failed. Each further failure
	// doubles it, up to thirty times this. Zero means one second.
	RestartBackoff time.Duration

	runtime *engineRuntime
}

type engineRuntime struct {
	mu         sync.Mutex
	capability agentapi.SensitiveString
	decoys     *decoyHistory
	// leak is the process's leak protection inventory. It outlives a proxy that
	// is started again and goes with the process.
	leak *leakGuard
	// flows holds what capture layers said about connections that have not
	// sent their CONNECT yet. It goes with the process as well, so a note
	// left while the proxy is started again is still found.
	flows *flowNotes
}

// drainingHandler prevents a new HTTP request from entering an engine that is
// shutting down. Waiting for the tracked handlers is required before the
// proxy's next start fetches a config with the shared Agent client.
type drainingHandler struct {
	handler http.Handler
	// refused is told of each request turned away here, which the handler
	// never sees.
	refused func(*http.Request)
	mu      sync.Mutex
	closing bool
	wg      sync.WaitGroup
}

// draining wraps the proxy for one engine run. A CONNECT turned away while
// the run ends uses its flow note up like any other CONNECT.
func (p *httpProxy) draining() *drainingHandler {
	return &drainingHandler{handler: p, refused: p.dropFlow}
}

func (h *drainingHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		if h.refused != nil {
			h.refused(request)
		}
		http.Error(writer, "Phase AI session is refreshing", http.StatusServiceUnavailable)
		return
	}
	h.wg.Add(1)
	h.mu.Unlock()
	defer h.wg.Done()
	h.handler.ServeHTTP(writer, request)
}

func (h *drainingHandler) closeAndWait() {
	h.mu.Lock()
	h.closing = true
	h.mu.Unlock()
	h.wg.Wait()
}

var engineRuntimeInitMu sync.Mutex

func New() *Engine {
	return &Engine{
		ListenAddress: DefaultProxyListenAddress,
		Stdout:        os.Stdout, Stderr: os.Stderr, runtime: &engineRuntime{decoys: newDecoyHistory()},
	}
}

// decoyHistory returns the process-wide credential-generation memory. It is
// created lazily so a zero Engine behaves like New().
func (e *Engine) decoyHistory() *decoyHistory {
	engineRuntimeInitMu.Lock()
	defer engineRuntimeInitMu.Unlock()
	if e.runtime == nil {
		e.runtime = &engineRuntime{}
	}
	if e.runtime.decoys == nil {
		e.runtime.decoys = newDecoyHistory()
	}
	return e.runtime.decoys
}

func (e *Engine) Ready() error {
	if e.PostgresListenAddress != "" {
		if err := validateExplicitListenPort(e.PostgresListenAddress, "local PostgreSQL proxy listener"); err != nil {
			return err
		}
		host, _, err := net.SplitHostPort(e.PostgresListenAddress)
		if err != nil || !phaseproxy.IsLoopbackHost(host) {
			return errors.New("local PostgreSQL proxy listener must bind to loopback")
		}
	}
	proxyAddress := defaultAddress(e.ListenAddress)
	if err := validateExplicitListenPort(proxyAddress, "local Phase AI proxy listener"); err != nil {
		return err
	}
	proxyHost, _, err := net.SplitHostPort(proxyAddress)
	if err != nil || !phaseproxy.IsLoopbackHost(proxyHost) {
		return errors.New("local Phase AI proxy listener must bind to loopback")
	}
	return nil
}

func validateExplicitListenPort(address, label string) error {
	_, rawPort, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return fmt.Errorf("%s address is invalid", label)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%s must use an explicit port from 1 through 65535; port 0/random allocation is not supported", label)
	}
	return nil
}

// followLeakSettings has the guard look for what this start's config says,
// and then what each refreshed config says. The guard outlives a start of the
// proxy, so a later start's config replaces what an earlier one said.
func followLeakSettings(leak *leakGuard, state *runtimeState, config *agentapi.RuntimeConfig) {
	leak.setLeakProtection(config.LeakProtection)
	state.setLeakSettings(leak.setLeakProtection)
}

// errLeakIdentityChanged refuses a start for a login that is not the one the
// process's leak protection was opened for: its inventory is another tenant's
// or login's.
var errLeakIdentityChanged = errors.New("this Phase AI proxy was started for another Phase login; stop it and start it again")

// leakGuard returns the process's leak protection, made for the first start's
// tenant and login. A start for another is refused, never served.
func (e *Engine) leakGuard(store *phaseproxy.InventoryStore, identity phaseproxy.InventoryIdentity) (*leakGuard, error) {
	engineRuntimeInitMu.Lock()
	defer engineRuntimeInitMu.Unlock()
	if e.runtime == nil {
		e.runtime = &engineRuntime{}
	}
	if !identity.Known() {
		identity = phaseproxy.InventoryIdentity{}
	}
	if e.runtime.leak == nil {
		guard, err := newStoredLeakGuard(os.Getenv(LeakProtectionEnvironmentKey), store, identity)
		if err != nil {
			return nil, fmt.Errorf("start leak protection: %w", err)
		}
		e.runtime.leak = guard
	}
	if e.runtime.leak.identity != identity {
		return nil, errLeakIdentityChanged
	}
	return e.runtime.leak, nil
}

// finishLeakWrites waits, bounded, for the inventory writes registrations
// left running.
func (e *Engine) finishLeakWrites() {
	engineRuntimeInitMu.Lock()
	var guard *leakGuard
	if e.runtime != nil {
		guard = e.runtime.leak
	}
	engineRuntimeInitMu.Unlock()
	if guard != nil && guard.inventory != nil {
		guard.inventory.Finish(phaseproxy.InventoryFinishWait)
	}
}

// servesIdentity refuses a start for a login that is not the one the process's
// leak protection was opened for. Before there is a guard, any login may be.
func (e *Engine) servesIdentity(identity phaseproxy.InventoryIdentity) error {
	engineRuntimeInitMu.Lock()
	defer engineRuntimeInitMu.Unlock()
	if !identity.Known() {
		identity = phaseproxy.InventoryIdentity{}
	}
	if e.runtime != nil && e.runtime.leak != nil && e.runtime.leak.identity != identity {
		return errLeakIdentityChanged
	}
	return nil
}

// processRuntimeCapability is the password a tool uses to reach this
// process's proxy. It is made once and kept for the life of the process, so
// it stays the same when the proxy is started again.
func (e *Engine) processRuntimeCapability() (agentapi.SensitiveString, error) {
	engineRuntimeInitMu.Lock()
	if e.runtime == nil {
		e.runtime = &engineRuntime{}
	}
	runtime := e.runtime
	engineRuntimeInitMu.Unlock()
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if runtime.capability.Reveal() != "" {
		return runtime.capability, nil
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate Phase AI runtime capability: %w", err)
	}
	runtime.capability = agentapi.SensitiveString("phase_runtime_" + base64.RawURLEncoding.EncodeToString(random))
	return runtime.capability, nil
}

func (e *Engine) Capabilities() airuntime.EngineCapabilities {
	return airuntime.EngineCapabilities{
		Protocols: []string{"http", "postgres"},
		InjectionActions: []string{
			"set_header", "replace_header", "remove_header", "set_param", "set_path", "replace_path_regex", "aws_sigv4", "pg_handshake", "basic_auth",
		},
		// sealed_material is what this engine can do with the right login; the
		// runtime advertises it only when the client holds an Agent token.
		Features: []string{agentapi.FeatureInjectionList, agentapi.FeatureWhenAbsent, agentapi.FeatureSealedMaterial, agentapi.FeatureAccessPolicy, agentapi.FeatureProviderRules},
	}
}

func (e *Engine) Serve(ctx context.Context, session *airuntime.ProxySession) error {
	return e.execute(ctx, session, nil)
}

// Run starts command behind the proxy and returns when the command has ended.
// The command is started once, with the environment of the proxy's first
// start. A config that changes what the command was given ends only that
// start of the proxy: the session is renewed and the proxy is started again
// under the running command, on the same address and with the same password,
// so the command never has to be started again for a Connection that was
// approved, changed, removed or has expired.
func (e *Engine) Run(parent context.Context, session *airuntime.ProxySession, command []string) error {
	if len(command) == 0 {
		return errors.New("a child command is required")
	}
	// The command outlives a start of the proxy, so an interrupt is caught for
	// as long as the command runs, between two starts as well.
	ctx, release := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer release()
	child := &managedChild{argv: command, stdout: e.Stdout, stderr: e.Stderr}
	// The proxy's address is kept from the first start to the end of the run.
	defer child.releaseAddress()
	// Whatever ends the run ends the command with it.
	defer child.stop()
	attempt := 0
	for {
		err := e.execute(ctx, session, child)
		if child.settled || !child.started() || session.Renew == nil {
			return err
		}
		next, err := e.renewUnder(ctx, session, child, err, &attempt)
		if next == nil {
			return err
		}
		session = next
	}
}

// renewUnder returns the session of the proxy's next start under a command
// that is still running. ended is what closed the last start, or kept one
// from beginning. A changed environment is followed at once. Anything else is
// tried again after a wait that doubles from RestartBackoff, for as long as
// the command lives: a Console that cannot be reached never stops it. No
// session is returned when the run is over: the command ended by itself
// meanwhile, and its result is the run's, or what went wrong is final.
func (e *Engine) renewUnder(ctx context.Context, session *airuntime.ProxySession, child *managedChild, ended error, attempt *int) (*airuntime.ProxySession, error) {
	backoff := e.RestartBackoff
	if backoff <= 0 {
		backoff = time.Second
	}
	for {
		if errors.Is(ended, airuntime.ErrSessionReprovisionRequired) {
			*attempt = 0
		} else {
			if endsCommand(ended) {
				return nil, ended
			}
			wait := time.NewTimer(min(backoff<<min(*attempt, 5), 30*backoff))
			*attempt++
			select {
			case <-child.done:
				wait.Stop()
				return nil, child.err
			case <-ctx.Done():
				wait.Stop()
				return nil, interrupted(ctx)
			case <-wait.C:
			}
		}
		// The fetch is given up as soon as the command ends: nothing is left
		// to start the proxy for, and its exit code must not wait on the Console.
		fetch, cancel := context.WithCancel(ctx)
		go func() {
			select {
			case <-child.done:
				cancel()
			case <-fetch.Done():
			}
		}()
		next, err := session.Renew(fetch)
		cancel()
		select {
		case <-child.done:
			return nil, child.err
		default:
		}
		if ctx.Err() != nil {
			return nil, interrupted(ctx)
		}
		if err == nil {
			return next, nil
		}
		ended = err
	}
}

// endsCommand reports whether what kept the proxy from starting again is
// final, so that the command it ran is stopped: the login or the Agent's
// access is gone.
func endsCommand(err error) bool {
	return errors.Is(err, airuntime.ErrAccessRevoked) || errors.Is(err, airuntime.ErrAuthenticationRequired) ||
		airuntime.AccessRevoked(err)
}

// interrupted is what a run that was interrupted between two starts of the
// proxy returns: nothing, as one interrupted while the proxy served.
func interrupted(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	return ctx.Err()
}

// startListener is one start's use of the address a run's proxy keeps. Closing
// it ends that start's Accept and leaves the address bound, so that between two
// starts of the proxy under a running command nothing else can take it (the
// hook daemon would, on another session's next prompt) and a connection made
// meanwhile waits for the next start instead of being refused.
type startListener struct {
	held   *net.TCPListener
	closed atomic.Bool
}

func (l *startListener) Accept() (net.Conn, error) {
	conn, err := l.held.Accept()
	if l.closed.Load() {
		// Woken by Close, or accepted as this start ended.
		if conn != nil {
			_ = conn.Close()
		}
		return nil, net.ErrClosed
	}
	return conn, err
}

// Close wakes a waiting Accept by a deadline that has passed. The next start
// clears it.
func (l *startListener) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	return l.held.SetDeadline(time.Now())
}

func (l *startListener) Addr() net.Addr { return l.held.Addr() }

// managedChild is the command phase ai run or phase ai exec runs behind the
// proxy. It is started once, with the environment of the proxy's first start,
// and keeps running while the proxy is started again under it.
type managedChild struct {
	argv           []string
	stdout, stderr io.Writer
	// cancel kills the command.
	cancel context.CancelFunc
	// done is closed when the command has ended, and err is then what it ended
	// with. It is nil until the command is started.
	done chan struct{}
	err  error
	// settled says a start of the proxy saw the command end, or ended it
	// itself: what that start returned is the result of the run.
	settled bool
	// address is the proxy's listener, kept from the first start to the end of
	// the run. The command was told this address and cannot be told another.
	address *net.TCPListener
}

// listen gives one start of the proxy its listener on the run's address.
func (c *managedChild) listen(address string) (net.Listener, error) {
	if c.address == nil {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return nil, err
		}
		tcp, ok := listener.(*net.TCPListener)
		if !ok {
			return listener, nil
		}
		c.address = tcp
	}
	// The start before this one woke its Accept with a deadline.
	if err := c.address.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return &startListener{held: c.address}, nil
}

// listenProxy opens the proxy's listener: the run's own when there is a
// managed child. An address another proxy holds is said in words a person
// can act on.
func listenProxy(child *managedChild, address string) (net.Listener, error) {
	var listener net.Listener
	var err error
	if child != nil {
		listener, err = child.listen(address)
	} else {
		listener, err = net.Listen("tcp", address)
	}
	if err == nil {
		return listener, nil
	}
	// 10048 is WSAEADDRINUSE, what Windows returns for an address in use.
	if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.Errno(10048)) {
		return nil, fmt.Errorf("Phase's proxy address %s is already in use: another phase ai run or phase ai exec is open on this machine, and one Phase proxy runs at a time. Close that one, then run this again.", address)
	}
	return nil, fmt.Errorf("listen for Phase AI HTTP proxy: %w", err)
}

func (c *managedChild) releaseAddress() {
	if c.address != nil {
		_ = c.address.Close()
	}
}

func (c *managedChild) started() bool { return c.done != nil }

func (c *managedChild) start(environment []string) error {
	ctx, cancel := context.WithCancel(context.Background())
	command := exec.CommandContext(ctx, c.argv[0], c.argv[1:]...)
	command.Env = environment
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, c.stdout, c.stderr
	if command.Stdout == nil {
		command.Stdout = os.Stdout
	}
	if command.Stderr == nil {
		command.Stderr = os.Stderr
	}
	if err := command.Start(); err != nil {
		cancel()
		return fmt.Errorf("start proxy-managed child: %w", err)
	}
	c.cancel, c.done = cancel, make(chan struct{})
	go func() {
		c.err = command.Wait()
		close(c.done)
		cancel()
	}()
	return nil
}

// stop kills the command if it is still running, and returns once it has ended.
func (c *managedChild) stop() {
	if !c.started() {
		return
	}
	c.cancel()
	<-c.done
}

// execute is one start of the proxy. With a child it serves that command:
// the first start launches it, and a later one finds it running.
func (e *Engine) execute(parent context.Context, session *airuntime.ProxySession, child *managedChild) error {
	// A later start under a running command says nothing on the terminal: the
	// command owns it.
	restart := child != nil && child.started()
	if err := e.Ready(); err != nil {
		return err
	}
	if session == nil || session.Config == nil {
		return errors.New("Agent proxy session is incomplete")
	}
	// Before anything is opened for it: this process serves one identity.
	if err := e.servesIdentity(session.Identity); err != nil {
		return err
	}
	runtimeCapability, err := e.processRuntimeCapability()
	if err != nil {
		return err
	}
	state, err := newRuntimeStateWithCapability(session, runtimeCapability)
	if err != nil {
		return err
	}
	defer state.destroy()
	// One Engine may serve several starts of the proxy in a row (the hook
	// daemon starts it again in place). Remember this start's Agent-visible
	// material so clients provisioned by an earlier one keep working after a
	// recycle.
	state.decoys = e.decoyHistory()
	state.decoys.remember(session.Config.Connections)
	startedWith := state.connectionHosts()

	proxyListener, err := listenProxy(child, defaultAddress(e.ListenAddress))
	if err != nil {
		return err
	}
	defer proxyListener.Close()
	if !listenerIsLoopback(proxyListener) {
		return errors.New("Phase AI proxy listener resolved on an unsafe interface")
	}

	transport := e.Transport
	if transport == nil {
		transport = defaultUpstreamTransport()
	}
	dial := e.DialContext
	if dial == nil {
		dial = defaultUpstreamDialer().DialContext
	}
	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	leak, err := e.leakGuard(session.Inventory, session.Identity)
	if err != nil {
		return err
	}
	followLeakSettings(leak, state, session.Config)
	events, err := newEventBuffer(state, e.EventFlushInterval, e.EventSpoolDirectory, 0)
	if err != nil {
		return err
	}
	events.leak = leak
	defer events.Stop()
	adapters, err := e.startProtocolAdapters(ctx, state, events, session.CA, dial)
	if err != nil {
		return err
	}
	defer adapters.Close()

	credential := runtimeCapability.Reveal()
	proxyAddress := proxyListener.Addr().String()
	proxyEndpoint, err := endpointForListener(proxyListener, false, "")
	if err != nil {
		return err
	}
	proxyURL := (&url.URL{Scheme: "http", User: url.UserPassword("phase", credential), Host: proxyAddress}).String()
	baseEnvironment := os.Environ()
	scopedTrustKeys := make([]string, 0)
	for _, connection := range session.Config.Connections {
		scopedTrustKeys = append(scopedTrustKeys, phaseproxy.ScopedTrustEnvironmentKeys(connection.PrimaryInjectionAction())...)
	}
	preparedCABundle, prepareErr := phaseproxy.PrepareStableProcessCABundle(session.CAPaths.Bundle, baseEnvironment, scopedTrustKeys)
	if prepareErr != nil {
		return prepareErr
	}
	if !preparedCABundle.Complete && !restart {
		writer := e.Stderr
		if writer == nil {
			writer = os.Stderr
		}
		trustHint := "System-store clients require the Phase CA trusted by `phase ai enable --trust-ca`"
		if session.CAPaths.MemoryOnly {
			trustHint = "System-store clients cannot trust the Phase CA because its key is kept in memory only"
		}
		_, _ = fmt.Fprintln(writer, "Phase AI could not build a complete replacement CA bundle. "+trustHint+"; clients that require SSL_CERT_FILE must inherit a complete public/enterprise CA bundle.")
	}
	session.CAPaths.Bundle = preparedCABundle.BundlePath
	session.CAPaths.BundleComplete = preparedCABundle.Complete
	// A model host named in an inherited NO_PROXY would never reach the
	// proxy, and nothing sent to it would be read.
	session.ReadHosts = leak.readHostNames()
	session.RunEnvironmentFile = e.RunEnvironmentFile
	processEnvironment, environmentErr := session.CompileProcessEnvironment(proxyURL, baseEnvironment, adapters.environment)
	if environmentErr != nil {
		return environmentErr
	}
	providerEnvironment, providerEnvironmentErr := session.ProviderProcessEnvironment()
	if providerEnvironmentErr != nil {
		return providerEnvironmentErr
	}
	endpoints := Endpoints{
		ProxyAddress: proxyAddress, ProxyURL: agentapi.SensitiveString(proxyURL),
		PostgresAddress:    adapters.postgresAddress,
		ProcessEnvironment: processEnvironment,
	}
	for _, connection := range session.Config.Connections {
		endpoints.Connections = append(endpoints.Connections, EndpointConnection{
			ConnectionID: connection.ConnectionID, Name: connection.ConnectionName,
			ServiceType: connection.ServiceType, Protocol: connection.Protocol,
		})
	}
	manifest := &manifestHandler{
		state: state, ca: session.CA, proxy: proxyEndpoint,
		postgres: adapters.postgresEndpoint, events: events,
		processEnvironment: processEnvironment, providerEnvironment: providerEnvironment,
	}
	environments := &connectionEnvironmentCompiler{session: session, proxyURL: proxyURL, base: baseEnvironment, adapters: adapters.environment}
	state.setEnvironmentCheck(environments.holdsFor(processEnvironment, e.ConnectionID))
	if e.ConnectionID != "" {
		selected, err := environments.compile(state, e.ConnectionID)
		if err != nil {
			return err
		}
		processEnvironment = selected.ProcessEnvironment
		endpoints.ProcessEnvironment = processEnvironment
		manifest.processEnvironment = processEnvironment
	}
	// A proxy started for one harness names its clients' flows as that tool's
	// wherever the tool's own list reads the host. Every host a list reads is
	// read either way, and in the same way. A label that names no listed tool
	// leaves the tool unknown.
	tool := leak.hosts.toolFor(session.HarnessLabel)
	control := &controlHandler{state: state, environments: environments, leak: leak, flows: e.flowNotes(), harness: e.Harness && child != nil, tool: tool}
	httpHandler := &httpProxy{
		state: state, ca: session.CA, transport: transport,
		dial: dial, lockdown: e.Lockdown, events: events, manifest: manifest, control: control, lifecycle: ctx,
		leak: leak, tool: tool, flows: e.flowNotes(),
	}
	trackedHandler := httpHandler.draining()
	proxyServer := &http.Server{
		Handler: trackedHandler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		serveHTTP(proxyServer, proxyListener, state)
	}()
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		e.monitor(ctx, state)
	}()
	if e.OnStarted != nil {
		e.OnStarted(endpoints)
	}
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		if e.OnConnectionsChanged != nil {
			e.watchConnections(ctx, state, startedWith)
		}
	}()

	var runErr error
	if child == nil {
		select {
		case <-ctx.Done():
			runErr = ctx.Err()
		case runErr = <-state.fatal:
		}
	} else {
		if !child.started() {
			environment, envErr := phaseproxy.ApplyProcessEnvironment(baseEnvironment, processEnvironment)
			if envErr != nil {
				return envErr
			}
			if err := child.start(environment); err != nil {
				return err
			}
		}
		select {
		case <-child.done:
			runErr, child.settled = child.err, true
		case runErr = <-state.fatal:
			// A config that changes what the command was given ends only this
			// start of the proxy: the command keeps running, and Run starts the
			// proxy again under it. Anything else that ends the proxy ends the
			// command too.
			if !errors.Is(runErr, airuntime.ErrSessionReprovisionRequired) {
				child.stop()
				child.settled = true
			}
		case <-ctx.Done():
			runErr = ctx.Err()
			child.stop()
			child.settled = true
		}
	}

	cancel()
	shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := proxyServer.Shutdown(shutdownContext); err != nil {
		_ = proxyServer.Close()
	}
	httpHandler.CloseHijacked()
	trackedHandler.closeAndWait()
	adapters.Close()
	<-serverDone
	<-monitorDone
	<-watchDone
	// Nothing registers any more: what was acknowledged reaches the store
	// before the process can exit.
	e.finishLeakWrites()
	if err := events.Stop(); err != nil {
		// The flush failure is reported, but a lifecycle error stays visible:
		// callers recognise one to start the proxy again, and revoked access
		// keeps its own message (its events cannot be sent any more).
		if errors.Is(runErr, airuntime.ErrSessionReprovisionRequired) || errors.Is(runErr, airuntime.ErrAccessRevoked) {
			return errors.Join(runErr, err)
		}
		return err
	}
	if errors.Is(runErr, context.Canceled) {
		return nil
	}
	return runErr
}

// defaultUpstreamTransport is what sends the proxy's requests when the engine
// is given no transport: Go's default, without the environment's proxy.
func defaultUpstreamTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, KeyLogWriter: tlskeylog.Writer()}
	return transport
}

// defaultUpstreamDialer opens the proxy's tunnels when the engine is given no
// dialer.
func defaultUpstreamDialer() *net.Dialer {
	return &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
}

func endpointForListener(listener net.Listener, tlsEnabled bool, serverName string) (remoteapi.Endpoint, error) {
	host, rawPort, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return remoteapi.Endpoint{}, err
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		return remoteapi.Endpoint{}, err
	}
	return remoteapi.Endpoint{Host: host, Port: port, TLS: tlsEnabled, TLSServerName: serverName}, nil
}

func serveHTTP(server *http.Server, listener net.Listener, state *runtimeState) {
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !strings.Contains(err.Error(), "use of closed network connection") {
		state.fail(errors.New("Phase AI listener stopped unexpectedly"))
	}
}

func defaultAddress(value string) string {
	if value == "" {
		return DefaultProxyListenAddress
	}
	return value
}

func listenerIsLoopback(listener net.Listener) bool {
	address, ok := listener.Addr().(*net.TCPAddr)
	return ok && address.IP.IsLoopback()
}
