package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/phasehq/cli/internal/leakguard"
	"github.com/phasehq/cli/internal/tunnel/engine"
	"github.com/phasehq/cli/internal/tunnel/helper"
	"github.com/phasehq/cli/pkg/phase"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
	sdk "github.com/phasehq/golang-sdk/v2/phase"
)

// errLeakProtectionUnreachable is the whole message an Agent login gets when
// its values cannot be protected. An Agent is given real values by export and
// run only because the proxy removes them from model traffic.
var errLeakProtectionUnreachable = errors.New("Phase could not reach leak protection, so no secret values were handed out. Run phase ai status to see why.")

// errLeakInventoryFull is the Agent's message when the proxy has no room for
// this login. A restart makes room and clears nothing that is stored.
var errLeakInventoryFull = errors.New("Phase's leak protection inventory has no room for more values from this login, so no secret values were handed out. Restarting the Phase AI proxy makes room: it starts again with the values registered most recently.")

// The same two for the engine of phase up, when it is the proxy that reads
// the Agent's model traffic and could not take the values.
var (
	// errLeakTunnelNotCapturing: the engine took the values, and the helper is not
	// sending it this machine's traffic, so nothing it holds is looked for anywhere.
	errLeakTunnelNotCapturing = errors.New("Phase's tunnel is not capturing at the moment, so this session's model traffic is not read and no secret values were handed out. Run phase status to see why.")
	errLeakTunnelUnreachable  = errors.New("Phase could not reach leak protection in the phase up engine, so no secret values were handed out. Run phase status to see why.")
	errLeakTunnelFull         = errors.New("Phase's leak protection inventory in the phase up engine has no room for more values from this login, so no secret values were handed out. Running phase down and then phase up makes room: it starts again with the values registered most recently.")
)

// errLeakModelTrafficUnread is the Agent's message when no proxy that reads
// its model traffic took the values: nothing would then keep them from a
// model, so none are handed out. The hook-managed proxy alone does not count,
// since it reads the traffic of commands in the Phase environment and never
// the harness's own. Turning the reading on is the human's to do, so the
// message names what they run: phase up where there is a tunnel, else the
// tool started with phase ai run.
var errLeakModelTrafficUnread = errors.New("Phase is not reading this session's model traffic, so no secret values were handed out. The human can turn that on " + modelTrafficHow() + ".")

// errLeakProtectionOff is the Agent's message when the proxy that would read its
// model traffic was started with leak protection off.
var errLeakProtectionOff = errors.New("Phase's leak protection is turned off, so nothing would keep a secret value from a model, and no secret values were handed out.")

// leakToolNames are the AI tools as a person knows them, by the names the proxy
// uses for them.
var leakToolNames = map[string]string{"claude": "Claude Code", "codex": "Codex", "opencode": "OpenCode", "cursor": "Grok Build"}

func leakToolName(tool string) string {
	if name := leakToolNames[tool]; name != "" {
		return name
	}
	return tool
}

// unreadWhy says why a tool's model traffic is passing unread, and what puts it
// right. It names the host, never anything that was sent.
func unreadWhy(unread leakguard.UnreadTool) (why, fix string) {
	switch unread.Reason {
	case leakguard.UnreadCertificate:
		return "it does not trust Phase's certificate, so its connection to " + unread.Host + " is passed through unread",
			"Start the tool again so it picks the certificate up, or start it with phase ai run."
	case leakguard.UnreadElsewhere:
		return "it sends its model traffic to " + unread.Host + ", which Phase cannot read",
			"Point the tool back at its own provider to use secrets with it."
	case leakguard.UnreadNotSupported:
		return "this version of Phase cannot read what it sends " + unread.Host,
			"Connections work there as usual. For work that needs secret values, use Claude Code, Codex or OpenCode."
	}
	// One body or message that went on unread, which the proxy names body_… or
	// message_…: nothing was handed over, and it clears by itself.
	if strings.HasPrefix(unread.Reason, "body_") || strings.HasPrefix(unread.Reason, "message_") {
		return "something it sent to " + unread.Host + " could not be read, reason " + unread.Reason,
			"Values are handed out again once a minute has passed without that happening."
	}
	return "its connection to " + unread.Host + " was handed on unread", "Run phase status to see why."
}

// errLeakToolUnread is the Agent's message when Phase is in the path and knows the
// model traffic of the tool the command runs under is passing it unread.
func errLeakToolUnread(answer leakguard.Interception) error {
	for _, unread := range answer.Unread {
		if unread.Tool == answer.Tool {
			why, fix := unreadWhy(unread)
			return fmt.Errorf("Phase is not reading %s's model traffic right now: %s. So no secret values were handed out. %s", leakToolName(answer.Tool), why, fix)
		}
	}
	return errLeakModelTrafficUnread
}

// unreadToolWarning is what a command that goes ahead says of another tool whose
// model traffic is passing unread: its values are not kept from that tool's model.
func unreadToolWarning(unread leakguard.UnreadTool) string {
	why, _ := unreadWhy(unread)
	return fmt.Sprintf("Phase: %s's model traffic is not being read (%s), so values from this command are not removed from it.", leakToolName(unread.Tool), why)
}

// modelTrafficHow is how the human has Phase read a tool's model traffic, in
// the words of the refusal and of the hook's status line.
func modelTrafficHow() string {
	if helper.Supported() {
		return "with phase up, or by starting the AI tool with phase ai run -- <tool>"
	}
	return "by starting the AI tool with phase ai run -- <tool>"
}

const (
	leakProtectionWarning    = "Phase: leak protection could not be reached, so values from this command are not removed from model traffic. Run phase ai status to see why."
	leakInventoryFullWarning = "Phase: the leak protection inventory has no room for more values from this login, so values from this command are not removed from model traffic. Restarting the Phase AI proxy makes room: it starts again with the values registered most recently."
	// The first two for the hook-managed proxy when it is one of several
	// proxies the command found. Another proxy may have taken the values, so
	// the line names this one and speaks of the model traffic it reads only.
	leakHookProxyWarning     = "Phase: the hook-managed Phase AI proxy could not be reached, so values from this command are not removed from the model traffic it reads. Run phase ai status to see why."
	leakHookProxyFullWarning = "Phase: the leak protection inventory of the hook-managed Phase AI proxy has no room for more values from this login, so values from this command are not removed from the model traffic it reads. Restarting the Phase AI proxy makes room: it starts again with the values registered most recently."
	// The same four for the proxy of a phase up engine, which phase ai status
	// does not show and phase ai does not restart.
	leakTunnelWarning          = "Phase: leak protection could not be reached, so values from this command are not removed from model traffic. Run phase status to see why."
	leakTunnelFullWarning      = "Phase: the leak protection inventory has no room for more values from this login, so values from this command are not removed from model traffic. Running phase down and then phase up makes room: it starts again with the values registered most recently."
	leakTunnelProxyWarning     = "Phase: the phase up engine could not be reached, so values from this command are not removed from the model traffic it reads. Run phase status to see why."
	leakTunnelProxyFullWarning = "Phase: the leak protection inventory of the phase up engine has no room for more values from this login, so values from this command are not removed from the model traffic it reads. Running phase down and then phase up makes room: it starts again with the values registered most recently."
)

// unprotectedWarning says how many of a command's values leak protection
// could not take, and how many it took only in part, and never which: a value
// too short or plain to tell from ordinary text is handed out all the same.
func unprotectedWarning(count, partial int) string {
	var sentences []string
	switch {
	case count == 1:
		sentences = append(sentences, "1 value from this command is too short or plain to protect, so it is not removed from model traffic.")
	case count > 1:
		sentences = append(sentences, fmt.Sprintf("%d values from this command are too short or plain to protect, so they are not removed from model traffic.", count))
	}
	switch {
	case partial == 1:
		sentences = append(sentences, "1 value from this command is protected in part: a part of it that may be secret could not be protected, so it is not removed from model traffic.")
	case partial > 1:
		sentences = append(sentences, fmt.Sprintf("%d values from this command are protected in part: parts of them that may be secret could not be protected, so they are not removed from model traffic.", partial))
	}
	return "Phase: " + strings.Join(sentences, " ")
}

// leakRuntimeSource names the source that finds the hook-managed proxy from
// the runtime state on disk, and leakTunnelSource the one that finds the proxy
// of a running phase up engine from the engine's.
const (
	leakRuntimeSource = "runtime"
	leakTunnelSource  = "up"
)

// leakProxyWarning is what a failed registration says of a proxy that is not
// the session's own: unreachable and full when it is the only proxy the
// command found, and the two that name it when it is one of several.
type leakProxyWarning struct {
	unreachable, full           string
	namedUnreachable, namedFull string
}

// leakProxyWarnings holds those lines by the source that found the proxy. A
// source that is not here speaks as the hook-managed proxy does on its own.
var leakProxyWarnings = map[string]leakProxyWarning{
	leakRuntimeSource: {leakProtectionWarning, leakInventoryFullWarning, leakHookProxyWarning, leakHookProxyFullWarning},
	leakTunnelSource:  {leakTunnelWarning, leakTunnelFullWarning, leakTunnelProxyWarning, leakTunnelProxyFullWarning},
}

// The session's own environment is leakguard's first source. The proxy the
// harness hooks keep running is the second: a command in a shell that does
// not load the Phase environment (Codex's and Cursor's shells, another
// terminal) still hands out values a harness on this machine can read. So
// can a command inside a session, which is why every source is asked and
// every proxy found is registered with. The proxy of a running phase up
// engine is the third: it is the one that reads the model traffic of the
// tools on this machine through the tunnel, whatever else runs.
func init() {
	leakguard.AddSource(leakguard.Source{Name: leakRuntimeSource, Find: hookRuntimeProxy, Restarting: hookRuntimeRestarting})
	leakguard.AddSource(leakguard.Source{Name: leakTunnelSource, Find: tunnelEngineProxy})
}

// leakRuntimeStat is the file check a command pays when no proxy runs, once
// for the runtime state and once for the runtime lock; tests count it.
var leakRuntimeStat = os.Lstat

// hookRuntimeProxy finds the hook-managed proxy the way phase ai status does:
// from the runtime state, when the process that wrote it is alive. With no
// state file it costs one stat, and it never touches the network.
func hookRuntimeProxy() (string, bool) {
	directory, err := hookRuntimeDir()
	if err != nil {
		return "", false
	}
	path := filepath.Join(directory, hookRuntimeStateFile)
	if _, err := leakRuntimeStat(path); err != nil {
		return "", false
	}
	state, err := readHookRuntimeState(path)
	if err != nil || validateHookRuntimeState(state, "") != nil {
		return "", false
	}
	return state.ProxyURL, true
}

// hookRuntimeRestarting reports a hook daemon that runs and has no proxy to
// register with at this moment. Each time it recycles its session the daemon
// closes its listener, some seconds later withdraws its state, and publishes
// it again once the Console has answered; while it starts there is a lock and
// no state yet. A value handed out in such a gap would never reach the
// inventory the daemon comes back with, so the gap is not taken for no proxy:
// the registration waits for it (leakguard.Proxy.Register).
//
// The runtime lock tells. Its process is alive, and either it is starting or
// recycling (what inspectHookRuntime calls starting), or it still owns the
// state it published: the seconds between its listener closing and its state
// going. With no lock file, as on any machine with no daemon, this costs one
// more stat and nothing is waited for. Liveness is all there is to go by, so
// a lock and state left by a daemon that was killed, whose process id another
// program holds by now, read as a daemon between two sessions.
func hookRuntimeRestarting() bool {
	directory, err := hookRuntimeDir()
	if err != nil {
		return false
	}
	path := filepath.Join(directory, hookRuntimeLockFile)
	if _, err := leakRuntimeStat(path); err != nil {
		return false
	}
	lock, err := readHookRuntimeLock(path)
	if err != nil {
		return false
	}
	if hookRuntimeStarting(lock) {
		return true
	}
	state, err := readHookRuntimeState(filepath.Join(directory, hookRuntimeStateFile))
	return err == nil && lock.PID > 0 && state.PID == lock.PID && state.Generation == lock.Generation && processIsAlive(lock.PID)
}

// leakTunnelStat is the one file check a command pays for phase up when no
// engine runs; tests count it.
var leakTunnelStat = os.Lstat

// tunnelEngineProxy finds the proxy of a running phase up engine from the
// state the engine keeps while its proxy serves a session, when the process
// that wrote it is alive. With no engine it costs one stat, and it never
// touches the network. State that is not the owner's alone, is not a regular
// file or is of another version is not used.
func tunnelEngineProxy() (string, bool) {
	directory, err := tunnelStateDirectory()
	if err != nil {
		return "", false
	}
	if _, err := leakTunnelStat(engine.ProxyStatePath(directory)); err != nil {
		return "", false
	}
	state, err := engine.ReadProxyState(directory)
	if err != nil || !processIsAlive(state.PID) {
		return "", false
	}
	return state.ProxyURL, true
}

// leakLocate finds the proxies to register with, leakIdentity says who this
// command is to them, and leakRegister registers with one of them; tests
// replace them.
var (
	leakLocate   = locateLeakProxy
	leakIdentity = phase.LoginIdentity
	leakRegister = func(ctx context.Context, proxy leakguard.Proxy, values []leakguard.Value) (leakguard.Result, error) {
		return proxy.Register(ctx, values)
	}
	// leakThroughTunnel asks through the tunnel whether interception is working,
	// and leakInterception asks a proxy that took the values: the engine of
	// phase up through the tunnel it serves, any other proxy directly.
	leakThroughTunnel = leakguard.InterceptionThroughTunnel
	leakInterception  = func(ctx context.Context, proxy leakguard.Proxy) (leakguard.Interception, error) {
		if proxy.Source == leakTunnelSource {
			return leakThroughTunnel(ctx)
		}
		return proxy.Interception(ctx)
	}
)

// locateLeakProxy is leakguard.Locate, except that a session's proxy at the
// address of a hook daemon that is gone is not trusted. On Windows the shell
// guard only probes the port, which a listener that took it over passes too.
func locateLeakProxy() []leakguard.Proxy {
	proxies := leakguard.Locate()
	for i, proxy := range proxies {
		if proxy.InSession() && proxy.URL != "" && sessionProxyOfDeadRuntime(proxy.URL) {
			proxies[i] = leakguard.Proxy{Source: leakguard.SourceSession}
		}
	}
	return proxies
}

// sessionProxyOfDeadRuntime reports a proxy address the hook daemon's state
// names while the process its runtime lock names is not alive.
func sessionProxyOfDeadRuntime(sessionURL string) bool {
	directory, err := hookRuntimeDir()
	if err != nil {
		return false
	}
	state, err := readHookRuntimeState(filepath.Join(directory, hookRuntimeStateFile))
	if err != nil || !sameProxyAddress(state.ProxyURL, sessionURL) {
		return false
	}
	lock, err := readHookRuntimeLock(filepath.Join(directory, hookRuntimeLockFile))
	return err != nil || lock.PID <= 0 || lock.PID != state.PID || !processIsAlive(lock.PID)
}

// sessionReadsModelTraffic reports a session whose proxy reads the model
// traffic of the tool the command runs under: one phase ai run opened, where
// the tool itself was started behind the proxy.
//
// The shell of a harness with Phase's hooks looks like a session too: the
// hooks give every command the proxy's environment. But that proxy is the
// hook-managed daemon, which the harness itself was never started behind, so
// it reads what the commands send and nothing of what the harness sends to
// its model. A value handed out there is in front of the model unread, unless
// the tunnel reads it. Before this was told apart, an Agent login in Claude
// Code or OpenCode was handed secret values with nothing reading its model
// traffic, which is the one case the refusal is for.
func sessionReadsModelTraffic(proxy leakguard.Proxy) bool {
	return proxy.InSession() && proxy.URL != "" && !hookManagedProxy(proxy.URL)
}

// hookManagedProxy reports a session proxy that is the daemon the harness
// hooks keep running: it listens where that daemon's state says, and the
// daemon is alive, so nothing else can be listening there.
func hookManagedProxy(sessionURL string) bool {
	if sessionURL == "" {
		return false
	}
	directory, err := hookRuntimeDir()
	if err != nil {
		return false
	}
	state, err := readHookRuntimeState(filepath.Join(directory, hookRuntimeStateFile))
	return err == nil && sameProxyAddress(state.ProxyURL, sessionURL) && processIsAlive(state.PID)
}

func sameProxyAddress(a, b string) bool {
	first, err := url.Parse(a)
	if err != nil {
		return false
	}
	second, err := url.Parse(b)
	return err == nil && first.Host != "" && strings.EqualFold(first.Host, second.Host)
}

// leakWarnings is where warnings go; tests replace it. Never stdout, which
// may be what the command's output is piped into.
var leakWarnings io.Writer = os.Stderr

// oncePerSource runs what it is given at most once in a process for each
// source.
type oncePerSource struct {
	mu   sync.Mutex
	done map[string]bool
}

func (o *oncePerSource) Do(source string, run func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done[source] {
		return
	}
	if o.done == nil {
		o.done = map[string]bool{}
	}
	o.done[source] = true
	run()
}

// proxyWarning: the warning about a proxy that failed a registration is
// printed at most once per source per process, since a command may hand out
// values many times.
var proxyWarning oncePerSource

// protectValues registers values with leak protection before the command
// hands them to anything outside the CLI.
func protectValues(ctx context.Context, agent bool, values []leakguard.Value) error {
	if len(values) == 0 {
		return nil
	}
	return protectValuesWith(ctx, leakLocate(), agent, values)
}

// inSession reports proxies found by a command that runs inside a session:
// the session's own proxy is then the first of them.
func inSession(proxies []leakguard.Proxy) bool {
	return len(proxies) > 0 && proxies[0].InSession()
}

// protectValuesWith registers values with every proxy that was found, one
// after another, and says what a failure means:
//   - the session's own proxy comes first and decides for the command: a
//     failure refuses it for an Agent login, before any other proxy is
//     spoken to, and warns otherwise. What the command hands out is in front
//     of the model;
//   - every other proxy is registered with as well, inside a session or not:
//     it reads the model traffic of tools the session's proxy never sees. A
//     failure there warns once and never refuses, whoever is logged in: the
//     command may have nothing to do with an AI tool. When it is one of
//     several proxies the warning names it;
//   - such a proxy that nothing listens at is no proxy: the state that named
//     it is stale, or its process id went to another program. Warning then
//     would warn on every command, in every shell. Nothing listens where the
//     connection is refused or is not made within the registration's short
//     dial timeout, which is how it shows where the system is slow to
//     refuse, as Windows can be (leakguard.ErrNotListening);
//   - unless its daemon is starting or recycling its session: the
//     registration has then waited for it (hookRuntimeRestarting), and a
//     daemon that did not come back in time is a proxy that could not be
//     reached, not one that is not running;
//   - an Agent login is refused unless a proxy that took the values says its
//     interception is working for this command (leakguard.Interception). The
//     engine of phase up is asked through the tunnel itself, with no proxy
//     settings, so an answer is the proof that the tunnel carries this
//     machine's traffic. A proxy that phase ai run started the tool behind
//     says so of itself. The hook-managed proxy is in no tool's path and says
//     no. A proxy that is in the path still says no while it knows the model
//     traffic of the tool the command runs under is passing it unread: a tool
//     that refuses Phase's certificate, or one pointed at a model service
//     Phase cannot read. Nothing is asked about the command itself, so one a
//     person types, a hook runs or a script starts is treated like one the
//     model asked for. An Agent is given real values only because they are
//     kept from the model; a personal login is warned as above and handed its
//     values;
//   - with no proxy at all, or none that runs, a personal login is told
//     nothing: the command may have nothing to do with an AI tool.
//
// Values a proxy took the registration of and could not protect, or protected
// only in part, are counted in a warning and handed out all the same. Every
// proxy is sent the same values, so the warning is given once, with the most
// any of them counted.
//
// What the registrations may take in all is leakguard's to bound: the first
// has a registration's usual time and each one after it what is left of that
// (leakguard.Proxy.Register).
func protectValuesWith(ctx context.Context, proxies []leakguard.Proxy, agent bool, values []leakguard.Value) error {
	if len(values) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// The command states its own login, the one its values were read with,
	// to every proxy: each may be running as another, and decides by this.
	var identity phaseproxy.InventoryIdentity
	if len(proxies) > 0 {
		identity = leakIdentity(ctx)
	}
	// running says some proxy runs: it took the values, or was there and
	// did not. unprotected and partial are the most values any of them could
	// not protect, or protected only in part.
	// read says a proxy that took the values says its interception is working
	// for this command; the session's own comes first, so it is settled by the
	// engine's turn. refusal is what the proxies that said no came to.
	// tunnelErr is the engine's failure when it could not take the values of
	// an Agent nothing else reads for.
	// The warnings wait until the command is known to go ahead: a refused
	// command says one thing.
	unprotected, partial := 0, 0
	read := false
	var tunnelErr error
	var refusal interceptionRefusal
	var warnings []func()
	for _, proxy := range proxies {
		proxy.Identity = identity
		result, err := leakRegister(ctx, proxy, values)
		full := errors.Is(err, leakguard.ErrInventoryFull)
		switch {
		case err == nil:
			// Only an Agent login is decided by this, and only it pays for the
			// question.
			if agent && !read {
				answer, askErr := leakInterception(ctx, proxy)
				if askErr == nil && answer.Working {
					read = true
					// A tool the command does not run under may be passing
					// unread all the same, and is named.
					for _, unread := range answer.Unread {
						line := unreadToolWarning(unread)
						warnings = append(warnings, func() { fmt.Fprintln(leakWarnings, line) })
					}
				} else {
					refusal.add(proxy.Source, answer, askErr)
				}
			}
			unprotected = max(unprotected, result.Unprotected)
			partial = max(partial, result.Partial)
		case proxy.InSession() && agent && full:
			return errLeakInventoryFull
		case proxy.InSession() && agent:
			return errLeakProtectionUnreachable
		case proxy.InSession():
			warning := leakProtectionWarning
			if full {
				warning = leakInventoryFullWarning
			}
			warnings = append(warnings, func() { fmt.Fprintln(leakWarnings, warning) })
		case errors.Is(err, leakguard.ErrNotListening):
			// Nothing listens where its state points: no proxy runs there.
		case agent && !read && proxy.Source == leakTunnelSource:
			tunnelErr = err
		default:
			source, warning := proxy.Source, failedProxyWarning(proxy.Source, len(proxies) > 1, full)
			warnings = append(warnings, func() { proxyWarning.Do(source, func() { fmt.Fprintln(leakWarnings, warning) }) })
		}
	}
	if agent && !read {
		switch {
		case errors.Is(tunnelErr, leakguard.ErrInventoryFull):
			return errLeakTunnelFull
		case tunnelErr != nil:
			return errLeakTunnelUnreachable
		}
		return refusal.err()
	}
	for _, warn := range warnings {
		warn()
	}
	if unprotected > 0 || partial > 0 {
		fmt.Fprintln(leakWarnings, unprotectedWarning(unprotected, partial))
	}
	return nil
}

// interceptionRefusal gathers what the proxies that took an Agent's values said
// when none of them had its interception working for the command.
type interceptionRefusal struct {
	// unread is the answer of a proxy that is in the path and knows the
	// command's tool is passing it unread.
	unread *leakguard.Interception
	// tunnel says the engine of phase up was asked, through its tunnel, and
	// off that a proxy was started with leak protection off.
	tunnel, off bool
}

func (r *interceptionRefusal) add(source string, answer leakguard.Interception, err error) {
	switch {
	case err == nil && answer.Reason == leakguard.ReasonToolUnread && r.unread == nil:
		r.unread = &answer
	case err == nil && answer.Reason == leakguard.ReasonOff:
		r.off = true
	}
	r.tunnel = r.tunnel || source == leakTunnelSource
}

// err is the one line an Agent is told. A proxy that is in the path and knows the
// tool is unread says the most. Otherwise an engine that was asked through its
// tunnel and did not hold the position means the tunnel carries nothing; and with
// no engine, nothing reads the session's model traffic at all.
func (r *interceptionRefusal) err() error {
	switch {
	case r.unread != nil:
		return errLeakToolUnread(*r.unread)
	case r.off:
		return errLeakProtectionOff
	case r.tunnel:
		return errLeakTunnelNotCapturing
	}
	return errLeakModelTrafficUnread
}

// failedProxyWarning is the line for a failed registration with the proxy a
// source other than the session's found. several says the command found
// more than one proxy, and full that this one's inventory is.
func failedProxyWarning(source string, several, full bool) string {
	lines, known := leakProxyWarnings[source]
	if !known {
		lines = leakProxyWarnings[leakRuntimeSource]
		several = false
	}
	switch {
	case several && full:
		return lines.namedFull
	case several:
		return lines.namedUnreachable
	case full:
		return lines.full
	}
	return lines.unreachable
}

// protectSecrets registers the secrets a command is about to hand out. A
// secret's placeholder id is its Phase id when the backend knows it, otherwise
// its key name, and the registration says which it is.
func protectSecrets(ctx context.Context, backend phase.SecretsBackend, secrets []sdk.SecretResult) error {
	_, agent := backend.(*phase.AgentBackend)
	proxies := leakLocate()
	if len(proxies) == 0 && !agent {
		return nil
	}
	values := leakValuesOf(backend, secrets)
	// Only a session treats an Agent login differently, and outside one only
	// the backend says whether this is an Agent login, so nothing else is read
	// for a command that registers nothing.
	if inSession(proxies) && !agent {
		agent = phase.ActiveLoginIsAgent()
	}
	return protectValuesWith(ctx, proxies, agent, values)
}

// learnSecrets tells leak protection about secrets a command read and does not
// show: a list without --show, or values masked for an Agent or under an AI
// tool. The CLI holds them all the same, and a person may paste one into the
// chat from somewhere else, so every proxy that runs is given them. Nothing is
// handed out here, so nothing is asked, refused or warned about: a proxy that
// could not take them knows what it knew before.
func learnSecrets(ctx context.Context, backend phase.SecretsBackend, secrets []sdk.SecretResult) {
	if len(secrets) == 0 {
		return
	}
	proxies := leakLocate()
	if len(proxies) == 0 {
		return
	}
	// These commands read a value as it is stored. One that refers to another
	// secret is a template, and its text is what configuration files hold too:
	// only what it resolves to is a secret, and that is registered when it is
	// handed out.
	var values []leakguard.Value
	for _, value := range leakValuesOf(backend, secrets) {
		if !secretReference.MatchString(value.Value) {
			values = append(values, value)
		}
	}
	if len(values) == 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	identity := leakIdentity(ctx)
	for _, proxy := range proxies {
		proxy.Identity = identity
		_, _ = leakRegister(ctx, proxy, values)
	}
}

// secretReference is a reference to another secret in a stored value: ${KEY},
// ${env.KEY} or ${app::env.KEY}.
var secretReference = regexp.MustCompile(`\$\{[^}]+\}`)

// leakValuesOf is the secrets of a command as leak protection takes them: all
// but those of a type it leaves alone, each under its Phase id when the
// backend knows it and its key name otherwise.
func leakValuesOf(backend phase.SecretsBackend, secrets []sdk.SecretResult) []leakguard.Value {
	typed, agent := backend.(*phase.AgentBackend)
	values := make([]leakguard.Value, 0, len(secrets))
	for _, secret := range secrets {
		value := leakguard.Value{Type: secret.Type, ID: secret.Key, KeyName: true, Value: secret.Value}
		if secret.IsDynamic {
			value.Type = "dynamic"
		}
		if agent {
			if id := typed.SecretID(secret); id != "" {
				value.ID, value.KeyName = id, false
			}
		}
		if !leakguard.Protectable(value.Type) {
			continue
		}
		values = append(values, value)
	}
	return values
}

// protectLeaseCredentials registers the credentials of the leases in a
// dynamic secrets response, each under its lease id.
func protectLeaseCredentials(ctx context.Context, payload []byte) error {
	var root any
	if json.Unmarshal(payload, &root) != nil {
		return nil
	}
	var values []leakguard.Value
	collectLeaseCredentials(root, &values, 0)
	if len(values) == 0 {
		return nil
	}
	return protectValues(ctx, phase.ActiveLoginIsAgent(), values)
}

func collectLeaseCredentials(node any, values *[]leakguard.Value, depth int) {
	if depth > 8 {
		return
	}
	switch value := node.(type) {
	case []any:
		for _, item := range value {
			collectLeaseCredentials(item, values, depth+1)
		}
	case map[string]any:
		if lease, ok := value["lease"].(map[string]any); ok {
			id, _ := lease["id"].(string)
			credentials, _ := lease["credentials"].([]any)
			for _, raw := range credentials {
				credential, _ := raw.(map[string]any)
				secret, _ := credential["value"].(string)
				if secret != "" {
					// A lease's id is the Console's own.
					*values = append(*values, leakguard.Value{Type: "dynamic", ID: id, Value: secret})
				}
			}
		}
		for key, item := range value {
			if key != "lease" {
				collectLeaseCredentials(item, values, depth+1)
			}
		}
	}
}
