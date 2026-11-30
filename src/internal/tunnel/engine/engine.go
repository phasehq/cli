// Package engine is the unprivileged half of `phase up`: the credential proxy, the
// user-space network stack in front of it, and the link to the privileged helper.
package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/aiproxy"
	"github.com/phasehq/cli/internal/airuntime"
	"github.com/phasehq/cli/internal/tlskeylog"
	"github.com/phasehq/cli/internal/tunnel"
	"github.com/phasehq/cli/internal/tunnel/control"
	"github.com/phasehq/cli/pkg/ai"
)

// The engine's loopback ports. They differ from `phase ai run`'s, so both can run.
const (
	DefaultProxyAddress    = "127.0.0.1:9553"
	DefaultPostgresAddress = "127.0.0.1:9554"
	DefaultWireGuardPort   = 9555
)

// ErrNoKeystore stops the engine when the certificate authority's key can only be
// kept in memory. Programs behind the tunnel trust the certificate authority through
// the system trust store, and one that is new in every process is never in it, so
// every Connection host would fail. The engine stops instead, and the helper steps
// aside. The process keeps an in-memory certificate authority once it has made one,
// so trying again in the same process would change nothing.
var ErrNoKeystore = errors.New("the certificate authority's key can't be kept in a system keystore, so programs couldn't trust it; phase up has stopped")

// memoryAuthorityServes says a certificate authority whose key is only in this
// process's memory is still one programs can come to trust. It is on Linux, where
// there is no trust store to put it in: programs are pointed at the file the
// certificate is written to, and read it when they start. Its cost is that a
// program which started before the engine did refuses the engine's certificates
// until it starts again. Tests replace it.
var memoryAuthorityServes = memoryAuthorityServesOn(runtime.GOOS)

func memoryAuthorityServesOn(system string) bool { return system == "linux" }

// Runtime starts the proxy with a config from the Console. airuntime.Runtime is one.
type Runtime interface {
	ServeManaged(context.Context, airuntime.Engine) error
}

// Config configures the engine.
type Config struct {
	Runtime         Runtime
	SocketPath      string
	StateDirectory  string
	ProxyAddress    string
	PostgresAddress string
	WireGuardPort   int
	Logf            func(format string, args ...any)
	// Upstream and UpstreamRootCAs replace how the proxy reaches providers. Tests use
	// them to reach stand-ins.
	Upstream        *tunnel.Upstream
	UpstreamRootCAs *x509.CertPool

	// Routes replace the routes that capture everything, for a run that captures
	// less. Model hosts are then captured by name too, as Connection hosts are, or
	// they would never reach the tunnel.
	Routes []string
	// Reader gives the tunnel the proxy's say on model traffic: which hosts are read,
	// and for which tool. ProxyReader is the proxy's own. Without one, no model host
	// is read, and the proxy is still told that every flow the tunnel hands it is the
	// tunnel's, from no known tool.
	Reader func(*aiproxy.Engine) tunnel.Reader
	// Owner finds the program that opened a flow. Tests replace it.
	Owner tunnel.OwnerFunc
	// OtherProxy says another proxy is set in the engine's environment, the one phase
	// up was started from. It is only reported.
	OtherProxy bool
	// PhaseProxies are more programs Phase's own proxies run from, beside the ones
	// the engine finds itself: the CLI that started it, since the engine runs from
	// another file than phase ai run and phase ai exec do.
	PhaseProxies []string
}

// Status is what `phase status` shows about the engine. It holds no credential.
type Status struct {
	PID          int            `json:"pid"`
	Started      time.Time      `json:"started"`
	Ready        bool           `json:"ready"`
	Interface    string         `json:"interface,omitempty"`
	Connections  []string       `json:"connections,omitempty"`
	Domains      []string       `json:"domains,omitempty"`
	Counts       map[string]int `json:"counts,omitempty"`
	TCPBytes     int64          `json:"tcpBytes"`
	UDPBytes     int64          `json:"udpBytes"`
	LastError    string         `json:"lastError,omitempty"`
	HelperLinked bool           `json:"helperLinked"`
	// HelperRefused is why the helper won't take this engine, when it won't: the
	// engine is not the program the helper was installed with. Nothing is captured
	// until the helper is installed again.
	HelperRefused string `json:"helperRefused,omitempty"`
	// SkippedNames counts the Connections' hosts that aren't among Domains, because
	// their names aren't ones a DNS entry can hold. It's a number only.
	SkippedNames int `json:"skippedNames,omitempty"`
	// OtherProxy says another proxy was set where phase up was started, so tools that
	// use it aren't read. It never holds the proxy's address.
	OtherProxy bool `json:"otherProxy,omitempty"`

	// Routes are what is captured in place of everything, when less was asked for.
	Routes []string `json:"routes,omitempty"`
	// ReadTools are the tools whose model traffic is read, each with its model hosts.
	// It's the proxy's own table, and says nothing about what any program did. What
	// programs did is in Counts, as numbers only: a flow to a model host is counted
	// as "read" for the host's own tool, "unread_not_tool" for any other program,
	// "owner_lookup_failed" when the program couldn't be found in time,
	// "unread_other_user" when it runs as another user (also counted for a
	// Connection's flow, which then gets no credential), "unread_phase_proxy" when
	// it is one of Phase's own proxies, which already put on their own credentials
	// (for a Connection's flow too), "connection_owner_unknown"
	// for a Connection's flow that got none because its program wasn't found,
	// "connection_other_site" for a flow to a Connection host's address whose
	// hello named a site no Connection has,
	// "unread_no_peer_rule" when the peer it came from has no way to name its tool,
	// "unread_no_proxy" when the proxy couldn't take it, "unread_not_noted" when
	// the proxy couldn't be told whose it was, and "unread_by_proxy" when the proxy
	// took it and only relayed it, as it does for a while when the tool keeps
	// refusing its certificate at that host. All but the first leave the flow
	// unread. "proxy_not_noted" is a Connection's flow that went to the proxy for its
	// credential without that word, and was read for nobody. "unread_no_hello" is a
	// flow to port 443 whose TLS hello didn't come in time: its host was never
	// known, so it went on unread whichever host that was. "udp_443_refused"
	// counts the datagrams to port 443 that were refused while everything is
	// captured, so that a program speaking HTTP/3 falls back to TCP.
	ReadTools map[string][]string `json:"readTools,omitempty"`
}

// StatusPath is where a running engine writes its status.
func StatusPath(directory string) string { return filepath.Join(directory, "engine.json") }

// ReadStatus reads a running engine's status.
func ReadStatus(directory string) (Status, error) {
	var status Status
	content, err := os.ReadFile(StatusPath(directory))
	if err != nil {
		return status, err
	}
	return status, json.Unmarshal(content, &status)
}

type engine struct {
	cfg     Config
	router  *tunnel.Router
	link    *helperLink
	started time.Time

	mu    sync.Mutex
	ready bool
	// published says the proxy's state is written for the session being served.
	published   bool
	connections []string
	domains     []string
	skipped     int
	lastError   string
}

// Run serves until ctx ends.
func Run(ctx context.Context, cfg Config) error {
	if cfg.ProxyAddress == "" {
		cfg.ProxyAddress = DefaultProxyAddress
	}
	if cfg.PostgresAddress == "" {
		cfg.PostgresAddress = DefaultPostgresAddress
	}
	if cfg.WireGuardPort == 0 {
		cfg.WireGuardPort = DefaultWireGuardPort
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if err := os.MkdirAll(cfg.StateDirectory, 0o700); err != nil {
		return err
	}
	// Before anything dials out: once everything is captured, a socket that isn't
	// pinned to the real interface would come straight back into the tunnel.
	tunnel.Physical.Refresh()
	go tunnel.Physical.Watch(ctx)

	upstream := cfg.Upstream
	if upstream == nil {
		upstream = tunnel.NewUpstream()
	}
	router := tunnel.NewRouter(upstream, cfg.Logf)
	if cfg.Owner != nil {
		router.FindOwnersWith(cfg.Owner, 0)
	}
	// Phase's other proxies already put their own credentials on what they send.
	router.RelayPhaseProxies(phaseProxyExecutables(cfg.PhaseProxies)...)
	proxy := aiproxy.New()
	routes := cfg.Routes
	if len(routes) == 0 {
		routes = tunnel.FullRoutes
	}
	// The router always has someone to tell the proxy whose flow a CONNECT carries.
	// The proxy takes a CONNECT it was told nothing about for a program that was
	// given the proxy through its environment, and reads any model host for it.
	reader := tunnel.Reader(proxyReader{proxy: proxy})
	if cfg.Reader != nil {
		reader = cfg.Reader(proxy)
	}
	// With everything captured, a model host is caught by the name in its TLS hello.
	// With less, it only reaches the tunnel if it's captured by name.
	router.Read(reader, len(cfg.Routes) > 0)
	stack, err := tunnel.NewStack(tunnel.Hooks{
		Prepare: router.Prepare, TCP: router.HandleTCP, UDP: router.HandleUDP, RefuseUDP: router.RefuseUDP,
		DNSAddr: tunnel.DNSAddress, DNS: router.AnswerDNS, Echo: router.Echo,
	}, tunnel.MTU)
	if err != nil {
		return err
	}
	defer stack.Close()
	device, err := tunnel.StartEngineDevice(stack, cfg.WireGuardPort)
	if err != nil {
		return fmt.Errorf("listen for the helper on 127.0.0.1:%d: %w", cfg.WireGuardPort, err)
	}
	defer device.Close()
	// An engine that was killed leaves its proxy's state behind. It names no proxy
	// of this engine's. Only now is it known to be nobody's: an engine that is still
	// running holds the port this one has just taken, and its state is left alone
	// by an engine that stops above for want of the port.
	_ = os.Remove(ProxyStatePath(cfg.StateDirectory))

	e := &engine{cfg: cfg, router: router, started: time.Now()}
	e.link = &helperLink{path: cfg.SocketPath, device: device, port: cfg.WireGuardPort, routes: routes, logf: cfg.Logf, ready: make(chan struct{})}
	go e.link.run(ctx)
	// The status file is gone, and nothing more is written to the state directory,
	// by the time Run returns, however it ends.
	statusContext, stopStatus := context.WithCancel(ctx)
	statusStopped := make(chan struct{})
	go func() {
		defer close(statusStopped)
		e.writeStatus(statusContext)
	}()
	defer func() {
		stopStatus()
		<-statusStopped
	}()

	proxy.ListenAddress = cfg.ProxyAddress
	proxy.PostgresListenAddress = cfg.PostgresAddress
	transport := upstream.Transport()
	if cfg.UpstreamRootCAs != nil {
		transport.TLSClientConfig.RootCAs = cfg.UpstreamRootCAs
		proxy.UpstreamTLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.UpstreamRootCAs, KeyLogWriter: tlskeylog.Writer()}
	}
	proxy.Transport = transport
	proxy.DialContext = upstream.DialContext
	proxy.EventSpoolDirectory = filepath.Join(cfg.StateDirectory, "events")
	proxy.Stdout, proxy.Stderr = io.Discard, io.Discard
	return e.serve(ctx, &sessionEngine{inner: proxy, engine: e})
}

// serve keeps the proxy running: it starts it again whenever what it handed out
// changes, retries with a growing wait when it can't start, and stops for good
// when the login is refused or the Console says its access is revoked.
func (e *engine) serve(ctx context.Context, session *sessionEngine) error {
	attempt := 0
	for ctx.Err() == nil {
		err := e.cfg.Runtime.ServeManaged(ctx, session)
		if ctx.Err() != nil {
			return nil
		}
		switch {
		case errors.Is(err, airuntime.ErrSessionReprovisionRequired):
			e.cfg.Logf("the Connections changed; starting the proxy again")
			attempt = 0
			continue
		case errors.Is(err, airuntime.ErrAuthenticationRequired), errors.Is(err, airuntime.ErrAccessRevoked), errors.Is(err, ErrNoKeystore):
			e.setError(err)
			return err
		case err == nil:
			attempt = 0
			continue
		}
		e.setError(err)
		delay := min(time.Second<<attempt, 30*time.Second)
		attempt++
		e.cfg.Logf("couldn't start the proxy: %v; retrying in %s", err, delay)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}

func (e *engine) setError(err error) {
	e.mu.Lock()
	e.lastError = err.Error()
	e.mu.Unlock()
}

// sessionEngine is the proxy, with the tunnel told about each session's Connections.
type sessionEngine struct {
	inner  *aiproxy.Engine
	engine *engine
}

func (s *sessionEngine) Ready() error                               { return s.inner.Ready() }
func (s *sessionEngine) Capabilities() airuntime.EngineCapabilities { return s.inner.Capabilities() }
func (s *sessionEngine) Run(context.Context, *airuntime.ProxySession, []string) error {
	return errors.New("phase up doesn't run commands")
}

func (s *sessionEngine) Serve(ctx context.Context, session *airuntime.ProxySession) error {
	if session.CAPaths.MemoryOnly && !memoryAuthorityServes {
		return ErrNoKeystore
	}
	rules := tunnel.RulesFromConnections(session.Config.Connections)
	names := connectionNames(session.Config.Connections)
	s.inner.OnStarted = func(endpoints aiproxy.Endpoints) {
		if err := s.engine.router.Update(endpoints.ProxyURL.Reveal(), endpoints.PostgresAddress, rules); err != nil {
			s.engine.setError(err)
			return
		}
		// From here a command on this machine can register a secret value it hands
		// out with the proxy's leak protection. Without the state such a value isn't
		// known to the proxy, and nothing would remove it from what a tool sends
		// its model. So the engine doesn't say it is ready, and says why instead.
		if err := s.engine.publishProxy(endpoints.ProxyURL.Reveal()); err != nil {
			s.engine.setError(fmt.Errorf("couldn't write the proxy's state, so secret values handed out on this machine wouldn't be registered with leak protection: %w", err))
			return
		}
		s.engine.serving(names)
	}
	s.inner.OnConnectionsChanged = s.connectionsChanged
	// What belongs to this session goes when the proxy stops serving it, however
	// that ends.
	defer s.engine.sessionStopped()
	return s.inner.Serve(ctx, session)
}

// sessionStopped forgets a session the proxy no longer serves: the state a command
// finds the proxy by, the router's way to the proxy with the capability it presents
// there, and that the engine was ready. Kept, the capability would be presented to
// whatever listened on the proxy's port next.
func (e *engine) sessionStopped() {
	e.withdrawProxy()
	e.router.Withdraw()
	e.mu.Lock()
	e.ready, e.published = false, false
	e.mu.Unlock()
}

// connectionsChanged follows a session whose Connections changed while it ran: a
// Connection added, given other hosts, or removed. Without it the tunnel would keep
// the hosts the session started with, and a new Connection's traffic would pass
// unread until the session was next reopened.
func (s *sessionEngine) connectionsChanged(connections []aiproxy.ConnectionHosts) {
	var rules []tunnel.Rule
	names := make([]string, 0, len(connections))
	for _, connection := range connections {
		for _, host := range connection.Hosts {
			rules = append(rules, tunnel.Rule{ConnectionID: connection.ConnectionID, Protocol: connection.Protocol, Host: host})
		}
		name := connection.Name
		if name == "" {
			name = connection.ConnectionID
		}
		names = append(names, name)
	}
	sort.Strings(names)
	s.engine.router.SetRules(rules)
	// A session whose proxy state couldn't be written isn't one the engine is ready
	// with, whatever its Connections become.
	s.engine.mu.Lock()
	published := s.engine.published
	s.engine.mu.Unlock()
	if published {
		s.engine.serving(names)
	}
}

// serving records which Connections the tunnel now serves, and sends the names to
// capture for them to the helper.
func (e *engine) serving(connections []string) {
	domains, skipped := e.router.CapturedDomains()
	e.mu.Lock()
	e.ready, e.connections, e.domains, e.skipped, e.lastError = true, connections, domains, skipped, ""
	e.mu.Unlock()
	e.link.setDomains(domains)
}

func connectionNames(connections []agentapi.Connection) []string {
	names := make([]string, 0, len(connections))
	for _, connection := range connections {
		name := connection.ConnectionName
		if name == "" {
			name = connection.ConnectionID
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (e *engine) writeStatus(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	path := StatusPath(e.cfg.StateDirectory)
	defer os.Remove(path)
	for {
		e.mu.Lock()
		name, _, _ := tunnel.Physical.Current()
		status := Status{
			PID: os.Getpid(), Started: e.started, Ready: e.ready, Interface: name,
			Connections: e.connections, Domains: e.domains, SkippedNames: e.skipped, Counts: e.router.Counts(),
			Routes: e.cfg.Routes, ReadTools: e.router.ReadTools(), OtherProxy: e.cfg.OtherProxy,
			TCPBytes:  e.router.Traffic.TCPUp.Load() + e.router.Traffic.TCPDown.Load(),
			UDPBytes:  e.router.Traffic.UDPUp.Load() + e.router.Traffic.UDPDown.Load(),
			LastError: e.lastError, HelperLinked: e.link.linked(), HelperRefused: e.link.refusal(),
		}
		e.mu.Unlock()
		if content, err := json.Marshal(status); err == nil {
			temporary := path + ".tmp"
			if os.WriteFile(temporary, content, 0o600) == nil {
				_ = os.Rename(temporary, path)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// helperLink attaches to the helper once the first session is ready, and stays
// attached. Its open connection is how the helper knows the engine is alive.
type helperLink struct {
	path   string
	device *tunnel.EngineDevice
	port   int
	// routes are what the helper is asked to send into the tunnel.
	routes []string
	logf   func(string, ...any)

	mu        sync.Mutex
	domains   []string
	ready     chan struct{}
	readyOnce sync.Once
	changed   chan struct{}
	attached  bool
	// refused is why the helper won't take this engine, while it won't.
	refused string
}

// refusedWait is how long the engine leaves the helper alone after being turned
// away. Asking again changes nothing until the helper is installed again.
var refusedWait = 30 * time.Second

func (l *helperLink) refusal() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refused
}

func (l *helperLink) setDomains(domains []string) {
	l.mu.Lock()
	l.domains = append([]string(nil), domains...)
	if l.changed == nil {
		l.changed = make(chan struct{}, 1)
	}
	changed := l.changed
	l.mu.Unlock()
	select {
	case changed <- struct{}{}:
	default:
	}
	l.readyOnce.Do(func() { close(l.ready) })
}

func (l *helperLink) linked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.attached
}

func (l *helperLink) run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-l.ready:
	}
	for ctx.Err() == nil {
		err := l.attach(ctx)
		wait := time.Second
		var refusal *control.Refusal
		l.mu.Lock()
		l.attached = false
		said := l.refused
		if errors.As(err, &refusal) {
			l.refused, wait = refusal.Reason, refusedWait
		} else {
			l.refused = ""
		}
		l.mu.Unlock()
		switch {
		case ctx.Err() != nil:
		case refusal != nil && said != refusal.Reason:
			// Said once: the engine keeps running, so that phase status can say why
			// nothing is captured.
			l.logf("the helper turned this engine away: %s", refusal.Reason)
		case refusal == nil && err != nil:
			l.logf("helper: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (l *helperLink) attach(ctx context.Context) error {
	asking, err := control.Dial(l.path)
	if err != nil {
		return err
	}
	// The helper looks at who is asking, and answers with a channel of its own
	// making. The attach is sent on that, and everything after it.
	conn, err := asking.OpenChannel(15 * time.Second)
	_ = asking.Close()
	if err != nil {
		return err
	}
	defer conn.Close()
	l.mu.Lock()
	domains := append([]string(nil), l.domains...)
	changed := l.changed
	l.mu.Unlock()
	reply, err := conn.Call(control.Request{Op: control.OpAttach, Attach: &control.Attach{
		EnginePublicKey: l.device.PublicKey, EnginePort: l.port, Domains: domains, Routes: l.routes,
	}}, 15*time.Second)
	if err != nil {
		return err
	}
	if err := l.device.SetPeer(reply.PeerPublicKey); err != nil {
		return err
	}
	l.mu.Lock()
	l.attached, l.refused = true, ""
	l.mu.Unlock()
	l.logf("attached to the helper")
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
			l.mu.Lock()
			domains := append([]string(nil), l.domains...)
			l.mu.Unlock()
			if err := conn.Send(control.Request{Op: control.OpUpdate, Domains: domains}); err != nil {
				return err
			}
		case <-ticker.C:
			if err := conn.Send(control.Request{Op: control.OpPing}); err != nil {
				return err
			}
		}
	}
}

// phaseProxyExecutables are the programs Phase runs its other proxies from: the ones
// named by whoever started the engine, which is the CLI that phase ai run and phase
// ai exec are run from; this executable; the helper Agent hooks start their proxy
// with; and the phase on PATH, because an engine that a hook started was not started
// by the CLI.
func phaseProxyExecutables(named []string) []string {
	executables := append([]string(nil), named...)
	if self, err := os.Executable(); err == nil {
		executables = append(executables, self)
	}
	if hook, err := ai.DefaultSharedHookExecutablePath(); err == nil {
		executables = append(executables, hook)
	}
	if cli, err := exec.LookPath("phase"); err == nil {
		if absolute, err := filepath.Abs(cli); err == nil {
			executables = append(executables, absolute)
		}
	}
	return executables
}
