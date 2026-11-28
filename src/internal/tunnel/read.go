package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/phasehq/cli/internal/tunnel/owner"
)

// Reader says which model hosts are read, and for which AI coding tool. The proxy
// implements it: the proxy does the reading, and the router only decides which flows
// it is handed.
//
// Every program's traffic reaches the router, a browser's included. Each tool has its
// own model hosts, and a host is read only for that tool's own processes. Any other
// program's traffic to the same host passes through untouched.
type Reader interface {
	// ReadsHost reports whether host is read for any tool. It's asked about every TLS
	// flow, so it has to be cheap. A flow it says no to costs nothing more.
	ReadsHost(host string) bool
	// ShouldRead reports whether host is read for tool.
	ShouldRead(tool, host string) bool
	// NoteFlow says who opened a flow, before its CONNECT is sent from connectFrom,
	// the router's own loopback address for it. peer is the peer the flow came from.
	// tool is the tool the flow is read for, or "" when it isn't to be read: a
	// Connection's host goes to the proxy for its credential whatever this user's
	// program opened the flow.
	//
	// The router calls it for every CONNECT it sends. One the proxy was told nothing
	// about would be taken for a program that was given the proxy through its
	// environment, where any model host is read. An error means the proxy couldn't
	// keep what it was told. closed is never nil. The router calls it once, when it is
	// done with the connection from connectFrom, whatever became of it, and before it
	// closes the connection: nothing else can connect from that address until then, so
	// what was said of it is never taken for another connection's.
	//
	// unread is for what the proxy's answer to the CONNECT can't say. The proxy may
	// answer that it serves the tunnel, and only then learn, from the program's TLS
	// hello, that it will hand the flow to its service unread. It calls unread when it
	// does, at most once, and never after closed.
	NoteFlow(connectFrom, peer, tool string, unread func()) (closed func(), err error)
	// ToolHosts lists the hosts read for each tool, for status and for capturing them
	// by name. A host that covers its subdomains is written "*.name".
	ToolHosts() map[string][]string
	// NoteControl says that the connection about to carry a control request from
	// connectFrom, the router's own loopback address for it, was sent through the
	// tunnel by a program that runs under tool, or under no tool when that is "".
	// A control request that arrives so is how the proxy knows the tunnel carries
	// this machine's traffic. closed is never nil, and is called when the router
	// is done with the connection.
	NoteControl(connectFrom, tool string) (closed func())
	// ElsewhereHost reports whether host belongs to a model service a tool can be
	// pointed at whose traffic is not read, and NoteElsewhere says a tool opened a
	// connection to one. ended is never nil, and is called when it has closed.
	ElsewhereHost(host string) bool
	NoteElsewhere(tool, host string) (ended func())
}

// PeerRule names the tool a peer's flow belongs to, or "" when it is no tool's. How
// that is known depends on the peer, so each peer has a rule of its own.
type PeerRule func(flow Flow) (tool string, err error)

// OwnerFunc finds the program that opened a connection, from the port it left by and
// where it goes. owner.Lookup is the one used outside tests.
type OwnerFunc func(ctx context.Context, localPort int, remote netip.AddrPort) (owner.Process, error)

const (
	// ownerWait is the longest a flow to a model host is held to learn which program
	// opened it. Past that it's left unread: a slow answer must never stall traffic.
	ownerWait = owner.Wait
	// ownerLookups is how many lookups run at once. Each starts a process, and a
	// program opening connections in a burst must not start one for each at once.
	ownerLookups = 8
)

// Read turns on reading model hosts as the reader says. byName also captures those
// hosts by DNS, which is how they reach the router when not everything is routed
// into the tunnel.
func (r *Router) Read(reader Reader, byName bool) {
	r.mu.Lock()
	r.reader, r.readNames = reader, byName
	r.mu.Unlock()
}

// FindOwnersWith replaces how a flow's program is found, and how long a flow waits
// for it; a wait of zero leaves that as it is. Tests use it.
func (r *Router) FindOwnersWith(find OwnerFunc, wait time.Duration) {
	r.mu.Lock()
	r.owner = find
	if wait > 0 {
		r.ownerWait = wait
	}
	r.mu.Unlock()
}

// SetPeerRule says how the flows of a peer are named. The local peer's rule is
// there from the start; a peer with no rule is read for no tool.
func (r *Router) SetPeerRule(peer string, rule PeerRule) {
	r.mu.Lock()
	r.peerRules[peer] = rule
	r.mu.Unlock()
}

func (r *Router) reading() (Reader, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.reader, r.readNames
}

// ReadTools lists the tools whose model hosts are read, with those hosts.
func (r *Router) ReadTools() map[string][]string {
	reader, _ := r.reading()
	if reader == nil {
		return nil
	}
	tools := map[string][]string{}
	for tool, hosts := range reader.ToolHosts() {
		if tool == "" || len(hosts) == 0 {
			continue
		}
		hosts = append([]string(nil), hosts...)
		sort.Strings(hosts)
		tools[tool] = hosts
	}
	return tools
}

// readByName reports whether name is a model host that is captured by DNS.
func (r *Router) readByName(name string) bool {
	reader, byName := r.reading()
	return byName && reader != nil && reader.ReadsHost(name)
}

// handOver decides whether the proxy takes a TLS flow to host, and what the proxy is
// told of it: tool is the tool the flow is read for, or "" when it isn't to be read.
// A Connection's host goes to the proxy when the flow is this user's own (see
// ownFlow). A model host goes only when the program that opened the flow is the tool
// that host is read for.
func (r *Router) handOver(flow Flow, host string, connection bool) (toProxy bool, tool string) {
	reader, _ := r.reading()
	// Nearly all traffic stops here, having cost one question about its host.
	if host == "" || reader == nil || !reader.ReadsHost(host) {
		return connection && r.ownFlow(flow), ""
	}
	tool, err := r.toolFor(flow, host, reader)
	if connection && err != nil && flow.peer() == LocalPeer {
		// The lookup that names the tool also says whose the flow is, and it failed.
		connection = false
	}
	return connection || tool != "", tool
}

// errOtherUser means the program that opened a flow on this machine runs as another
// user.
var errOtherUser = errors.New("the program runs as another user")

// errPhaseProxy means the program that opened a flow is one of Phase's own proxies,
// such as the one Agent hooks start or one phase ai run starts. That proxy already
// put its own Connections' credentials on the flow and enforced their rules, so the
// flow goes on unread: here it would carry a credential that is not this engine's
// decoy and be refused. Nothing is given to such a flow, so a program that only
// looks like one of these gets nothing it could not reach on its own.
var errPhaseProxy = errors.New("the program is one of Phase's own proxies")

// RelayPhaseProxies names the executables of Phase's own proxies, whose flows go on
// unread (see errPhaseProxy). A path that can't be read is compared as written.
func (r *Router) RelayPhaseProxies(executables ...string) {
	kept := make([]string, 0, len(executables))
	for _, executable := range executables {
		if executable != "" {
			kept = append(kept, filepath.Clean(executable))
		}
	}
	r.mu.Lock()
	r.phaseProxies = kept
	r.mu.Unlock()
}

// phaseProxy reports whether a program is one of the executables RelayPhaseProxies
// named: the same file, whatever path or link it was started by.
func (r *Router) phaseProxy(process owner.Process) bool {
	if process.Executable == "" {
		return false
	}
	r.mu.RLock()
	proxies := r.phaseProxies
	r.mu.RUnlock()
	if len(proxies) == 0 {
		return false
	}
	started := filepath.Clean(process.Executable)
	startedInfo, startedErr := os.Stat(started)
	for _, proxy := range proxies {
		if started == proxy {
			return true
		}
		if startedErr != nil {
			continue
		}
		if info, err := os.Stat(proxy); err == nil && os.SameFile(startedInfo, info) {
			return true
		}
	}
	return false
}

// ownFlow reports whether a flow may be given what only the proxy has, such as a
// Connection's credential. Every user's traffic on this machine reaches the tunnel,
// so a flow from here qualifies only when its program is found and runs as this
// user: not knowing means no. Another peer's flows are that peer's to vouch for.
func (r *Router) ownFlow(flow Flow) bool {
	if flow.peer() != LocalPeer {
		return true
	}
	if _, err := r.localOwner(flow); err != nil {
		switch {
		case errors.Is(err, errOtherUser):
			r.count("unread_other_user")
		case errors.Is(err, errPhaseProxy):
			r.count("unread_phase_proxy")
		default:
			r.count("connection_owner_unknown")
		}
		return false
	}
	return true
}

// controlProgram finds the program behind a request to the control host, and says
// whether it is answered: this user's own program is, whatever it is. Phase's own
// CLI is such a program, though a flow of its to anywhere else is left alone
// (errPhaseProxy): a command that asks whether interception is working asks here,
// through the tunnel. The process number is 0 for another peer's flow, whose
// programs can't be looked at from here.
func (r *Router) controlProgram(flow Flow) (pid int, own bool) {
	if flow.peer() != LocalPeer {
		return 0, true
	}
	process, err := r.ownerOf(flow)
	switch {
	case err != nil:
		r.count("connection_owner_unknown")
		return 0, false
	case process.UID != r.uid:
		r.count("unread_other_user")
		return 0, false
	}
	return process.PID, true
}

// ownerFailure names the count for a flow whose program couldn't be vouched for.
func ownerFailure(err error) string {
	switch {
	case errors.Is(err, errOtherUser):
		return "unread_other_user"
	case errors.Is(err, errPhaseProxy):
		return "unread_phase_proxy"
	}
	return "owner_lookup_failed"
}

// errNotNoted means the proxy couldn't keep what it was told about a flow, so the
// flow wasn't handed to it.
var errNotNoted = errors.New("the proxy couldn't be told whose flow this is")

// unreadByProxy counts a tool's model flow that the proxy took and only relayed: it
// went through the proxy, and nothing of it was read.
const unreadByProxy = "unread_by_proxy"

// handed is how a flow that was handed to the proxy for a tool has been counted.
// The proxy has two chances to say it isn't reading the flow: in its answer to the
// CONNECT, and afterwards, once it has seen the program's TLS hello.
type handed struct {
	// counted says the proxy's answer has been counted, and unread that the flow
	// is counted as one the proxy didn't read, or will be once it is answered.
	counted, unread bool
}

// countHanded counts a flow by the proxy's answer to its CONNECT: read when the
// proxy serves the tunnel itself and hasn't said since that it handed it on.
func (r *Router) countHanded(flow *handed, served bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	flow.counted = true
	if served && !flow.unread {
		r.counts["read"]++
		return
	}
	flow.unread = true
	r.counts[unreadByProxy]++
}

// wentUnread is the proxy's word that it handed a flow to its service unread after
// all. A flow that was counted as read by its answer moves to the other count.
func (r *Router) wentUnread(flow *handed) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if flow.unread {
		return
	}
	flow.unread = true
	if flow.counted {
		if r.counts["read"]--; r.counts["read"] == 0 {
			delete(r.counts, "read")
		}
		r.counts[unreadByProxy]++
	}
}

// unreadBecause names the count for a model flow that went on unread because the
// proxy didn't take it.
func unreadBecause(err error) string {
	if errors.Is(err, errNotNoted) {
		return "unread_not_noted"
	}
	return "unread_no_proxy"
}

// toolFor names the tool a flow to host is read for, as the rule of the flow's peer
// says. It's "" when that isn't the host's tool, and when the rule can't say in
// time or the peer has none: not knowing means not reading. err is the rule's.
func (r *Router) toolFor(flow Flow, host string, reader Reader) (string, error) {
	r.mu.RLock()
	rule := r.peerRules[flow.peer()]
	r.mu.RUnlock()
	if rule == nil {
		r.count("unread_no_peer_rule")
		return "", nil
	}
	tool, err := rule(flow)
	if err != nil {
		r.count(ownerFailure(err))
		return "", err
	}
	if tool == "" || !reader.ShouldRead(tool, host) {
		r.count("unread_not_tool")
		return "", nil
	}
	return tool, nil
}

// localTool is the local peer's rule: a flow belongs to the tool that the program
// which opened it on this machine is, when that program is this user's. No other
// peer's flows can be asked about so.
func (r *Router) localTool(flow Flow) (string, error) {
	process, err := r.localOwner(flow)
	if err != nil {
		return "", err
	}
	return owner.Identify(process), nil
}

// toolAbove names the tool a program of this machine runs under: the program itself
// when it is a tool, or the nearest tool that started it. It is "" for a program no
// tool started, and for one that wasn't found.
func (r *Router) toolAbove(pid int) string {
	if pid <= 0 {
		return ""
	}
	r.mu.RLock()
	above := r.above
	r.mu.RUnlock()
	return above(pid)
}

// localOwner finds the program that opened a flow on this machine, and fails with
// errOtherUser when it runs as another user than the engine, and errPhaseProxy when
// it is one of Phase's own proxies.
func (r *Router) localOwner(flow Flow) (owner.Process, error) {
	process, err := r.ownerOf(flow)
	if err != nil {
		return owner.Process{}, err
	}
	if process.UID != r.uid {
		return owner.Process{}, errOtherUser
	}
	if r.phaseProxy(process) {
		return owner.Process{}, errPhaseProxy
	}
	return process, nil
}

// ownerOf finds the program that opened a flow, by the port the flow left from. A
// flow reaches the tunnel with the program's own port, so the port names its socket.
// It never takes longer than the router's wait, whatever the lookup does.
//
// It only means something for a program on this machine, which is why it is asked
// through the local peer's rule alone.
func (r *Router) ownerOf(flow Flow) (owner.Process, error) {
	r.mu.RLock()
	find, wait := r.owner, r.ownerWait
	r.mu.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	select {
	case r.lookups <- struct{}{}:
	case <-ctx.Done():
		return owner.Process{}, ctx.Err()
	}
	type answer struct {
		process owner.Process
		err     error
	}
	found := make(chan answer, 1)
	go func() {
		defer func() { <-r.lookups }()
		process, err := find(ctx, int(flow.Source.Port()), flow.Dest)
		found <- answer{process, err}
	}()
	select {
	case result := <-found:
		return result.process, result.err
	case <-ctx.Done():
		return owner.Process{}, ctx.Err()
	}
}

// ReadDomains are the names to capture by DNS for the hosts a reader lists. An entry
// covers a name's subdomains, so "*.name" and "name" are one entry.
func ReadDomains(hosts map[string][]string) []string {
	seen := map[string]bool{}
	for _, names := range hosts {
		for _, name := range names {
			name = strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "*."), ".")
			if CapturableDomain(name) {
				seen[name] = true
			}
		}
	}
	domains := make([]string, 0, len(seen))
	for domain := range seen {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains
}

// CapturableDomain is the rule for a name the helper will write a DNS entry for: the
// helper applies it, and the engine leaves out any name that breaks it, because the
// helper refuses a whole attach over one that does.
func CapturableDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || !strings.Contains(domain, ".") {
		return false
	}
	for _, r := range domain {
		if !(r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}
