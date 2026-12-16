package aiproxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/remoteapi"
)

// An Agent is handed a secret's real value only because Phase replaces it in the
// model traffic it reads. So before a command hands one out it asks whether Phase's
// interception is working (POST /v1/interception), and the answer is yes when two
// things hold.
//
// The proxy is in the path of the machine's traffic. A tunnel's engine knows it is
// when the question itself arrived through the tunnel: the command sends it to the
// control host with no proxy settings, as any program's traffic leaves, and only a
// tunnel that is capturing carries it here. A proxy that phase ai run started an AI
// tool behind is in that tool's path by how it was started. Any other proxy, the one
// a harness's hooks keep running for one, is not: a harness is never started behind
// it.
//
// And the proxy does not know of model traffic that is passing it unread, for the
// tool the command runs under: a tool that keeps refusing the proxy's certificate
// and is handed to its service as it came, one that sends its model traffic to a
// service the proxy cannot read, one whose own service the proxy has no reader for
// (the table lists its hosts as not read), or one that has just sent a model host
// something the proxy could not read, where the host's rule counts that (countUnread). A
// command no tool started is answered yes while the proxy is in the path, and told
// which tools are passing unread.
//
// Nothing is asked of the command itself: not who started it, nor why.

const (
	// Why interception is not working for a command. InterceptionNotInPath: this
	// proxy is not in the path of the machine's or the tool's traffic, or was not
	// asked through it. InterceptionToolUnread: the model traffic of the tool the
	// command runs under is passing unread. InterceptionOff: leak protection is
	// off, so nothing is read.
	InterceptionNotInPath  = "not_in_path"
	InterceptionToolUnread = "tool_unread"
	InterceptionOff        = "leak_protection_off"

	// leakReasonElsewhere is why a tool's model traffic is not read when the tool
	// sends it to a model service the proxy does not read at all.
	leakReasonElsewhere = "model_host_elsewhere"
)

// modelServiceElsewhere names the model service a host belongs to when it is one a
// listed tool can be pointed at in place of its own provider, and whose traffic the
// proxy does not read: a request to it is signed by the tool, or shaped in a way
// the proxy has no reader for. It is "" for any other host.
func modelServiceElsewhere(host string) string {
	host = leakHostName(host)
	switch {
	case strings.HasPrefix(host, "bedrock") && (strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".api.aws")):
		return "Amazon Bedrock"
	case host == "aiplatform.googleapis.com" || strings.HasSuffix(host, "-aiplatform.googleapis.com"):
		return "Google Vertex AI"
	case strings.HasSuffix(host, ".openai.azure.com") || strings.HasSuffix(host, ".services.ai.azure.com"):
		return "Azure"
	}
	return ""
}

// unreadTools remembers which AI tools have model traffic passing the proxy unread
// at this moment, where to, and why. A connection counts while it is open and for
// unreadPeriod after it was opened, which is how status counts a host as not read.
type unreadTools struct {
	mu    sync.Mutex
	tools map[unreadCause]*unreadState
	now   func() time.Time
}

type unreadCause struct{ tool, host, reason string }

type unreadState struct {
	open int
	// opened is when the latest such connection was opened.
	opened time.Time
}

func newUnreadTools() *unreadTools { return &unreadTools{tools: map[unreadCause]*unreadState{}} }

func (u *unreadTools) clock() time.Time {
	if u.now != nil {
		return u.now()
	}
	return time.Now()
}

// passing records a connection of a tool's that goes on unread, and returns what
// its end is told to. A connection of no known tool is not kept.
func (u *unreadTools) passing(tool, host, reason string) (ended func()) {
	if u == nil || tool == "" {
		return func() {}
	}
	now := u.clock()
	u.mu.Lock()
	defer u.mu.Unlock()
	cause := unreadCause{tool: tool, host: leakHostName(host), reason: reason}
	state := u.tools[cause]
	if state == nil {
		if len(u.tools) >= maxRememberedHosts {
			for other, kept := range u.tools {
				if kept.open == 0 && now.Sub(kept.opened) >= unreadPeriod {
					delete(u.tools, other)
				}
			}
			if len(u.tools) >= maxRememberedHosts {
				return func() {}
			}
		}
		state = &unreadState{}
		u.tools[cause] = state
	}
	state.open++
	state.opened = now
	var once sync.Once
	return func() {
		once.Do(func() {
			u.mu.Lock()
			defer u.mu.Unlock()
			state.open--
		})
	}
}

// list names the tools whose model traffic is passing unread now, in a fixed order.
func (u *unreadTools) list() []remoteapi.UnreadTool {
	if u == nil {
		return nil
	}
	now := u.clock()
	u.mu.Lock()
	defer u.mu.Unlock()
	var unread []remoteapi.UnreadTool
	for cause, state := range u.tools {
		if state.open > 0 || now.Sub(state.opened) < unreadPeriod {
			unread = append(unread, remoteapi.UnreadTool{Tool: cause.tool, Host: cause.host, Reason: cause.reason})
		}
	}
	sort.Slice(unread, func(i, j int) bool {
		a, b := unread[i], unread[j]
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Reason < b.Reason
	})
	return unread
}

// toolUnread records that a connection to a host read for leak protection is going
// on unread, against the tool it is read for. Only this machine's tools are kept:
// what another capture peer's programs do is that peer's to answer for.
func (g *leakGuard) toolUnread(match *leakHostMatch, reason string) (ended func()) {
	if g == nil || match == nil || match.flow.peer() != PeerLocal {
		return func() {}
	}
	return g.passing.passing(match.harness, match.key.host, reason)
}

// countUnread records, on a host whose rule counts it (leakHostRule.CountUnread),
// that something a tool sent went on without being read. It is a moment and not
// a connection, so the tool counts as unread for unreadPeriod from now.
func (g *leakGuard) countUnread(scan *leakScan) {
	if g == nil || scan == nil || scan.unread == "" || scan.match == nil || !scan.match.rule.CountUnread {
		return
	}
	g.toolUnread(scan.match, scan.unread)()
}

// noteControl records that the connection from remoteAddr carries a control request
// that reached a tunnel, and the tool the program that sent it runs under, until
// the function it returns is called. Only code in this process writes it.
func (n *flowNotes) noteControl(remoteAddr, tool string) (closed func()) {
	address, ok := loopbackAddress(remoteAddr)
	tool = strings.ToLower(strings.TrimSpace(tool))
	if !ok || !flowToolPattern.MatchString(tool) {
		return func() {}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.control == nil {
		n.control = map[netip.AddrPort]controlNote{}
	}
	n.marks++
	mark := n.marks
	n.control[address] = controlNote{mark: mark, tool: tool}
	return func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.control[address].mark == mark {
			delete(n.control, address)
		}
	}
}

// controlNote is one connection a tunnel opened to carry a control request.
type controlNote struct {
	mark uint64
	tool string
}

// controlFrom reports whether the connection from remoteAddr carries a control
// request a tunnel brought, and the tool its program runs under.
func (n *flowNotes) controlFrom(remoteAddr string) (tool string, noted bool) {
	if n == nil {
		return "", false
	}
	address, ok := loopbackAddress(remoteAddr)
	if !ok {
		return "", false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	note, noted := n.control[address]
	return note.tool, noted
}

// NoteControl tells the proxy that the connection a tunnel has just opened to it,
// from remoteAddr (that connection's LocalAddr), carries a control request that a
// program sent through the tunnel, and which AI tool that program runs under, or ""
// for none. It returns what the tunnel calls when it is done with the connection.
// A control request the proxy was told this about arrived through the tunnel: that
// is what shows the tunnel is carrying the machine's traffic.
func (e *Engine) NoteControl(remoteAddr, tool string) (closed func()) {
	return e.flowNotes().noteControl(remoteAddr, tool)
}

// ModelServiceElsewhere reports whether host belongs to a model service a tool can
// be pointed at whose traffic the proxy does not read.
func (e *Engine) ModelServiceElsewhere(host string) bool { return modelServiceElsewhere(host) != "" }

// NoteElsewhere tells the proxy that a tool on this machine has opened a connection
// to such a service, and returns what is called when the connection ends.
func (e *Engine) NoteElsewhere(tool, host string) (ended func()) {
	guard, err := e.leakHosts()
	if err != nil {
		return func() {}
	}
	return guard.passing.passing(tool, host, leakReasonElsewhere)
}

const invalidInterceptionMessage = "The interception request must be {\"schemaVersion\":1}."

// interception answers a command that is about to hand an Agent secret values:
// whether Phase's interception is working for it. See the top of this file.
func (h *controlHandler) interception(w http.ResponseWriter, req *http.Request) {
	if h.leak == nil {
		writeControlError(w, http.StatusServiceUnavailable, "leak_protection_unavailable", "Leak protection is not running in this proxy.", false)
		return
	}
	if !controlJSONContentType(req) {
		writeControlError(w, http.StatusUnsupportedMediaType, "invalid_control_content_type", "The request Content-Type must be application/json.", false)
		return
	}
	var request remoteapi.InterceptionRequest
	decoder := json.NewDecoder(io.LimitReader(req.Body, maxInventoryKeyBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || request.SchemaVersion != agentapi.SchemaVersion {
		writeControlError(w, http.StatusBadRequest, "invalid_interception_request", invalidInterceptionMessage, false)
		return
	}
	// The tool is the one the tunnel found the asking program under, or, behind a
	// proxy an AI tool was started behind, that tool.
	tool, throughTunnel := h.flows.controlFrom(req.RemoteAddr)
	if !throughTunnel {
		tool = h.tool
	}
	answer := remoteapi.InterceptionResponse{SchemaVersion: agentapi.SchemaVersion, Tool: tool, Unread: h.leak.passing.list()}
	// A tool the table knows and reads no host of is unread at all times.
	if host, reason, never := h.leak.hosts.neverRead(tool); never && !unreadFor(answer.Unread, tool) {
		answer.Unread = append(answer.Unread, remoteapi.UnreadTool{Tool: tool, Host: host, Reason: reason})
	}
	switch {
	case h.leak.mode == leakModeOff:
		answer.Reason = InterceptionOff
	case !throughTunnel && !h.harness:
		answer.Reason = InterceptionNotInPath
	case tool != "" && unreadFor(answer.Unread, tool):
		answer.Reason = InterceptionToolUnread
	default:
		answer.Working = true
	}
	h.writeForward(w, answer, nil)
}

func unreadFor(unread []remoteapi.UnreadTool, tool string) bool {
	for _, entry := range unread {
		if entry.Tool == tool {
			return true
		}
	}
	return false
}
