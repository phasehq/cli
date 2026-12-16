package leakguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/remoteapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// Interception is a proxy's answer to a command that is about to hand out secret
// values: whether Phase's interception is working for it, so that a value it hands
// out is replaced before it reaches a model. The proxy decides, and nothing the
// command says of itself enters into it.
type Interception struct {
	// Working says the proxy is in the path of the traffic and knows of no model
	// traffic of the command's tool passing it unread.
	Working bool
	// Reason says why not: ReasonNotInPath, ReasonToolUnread or ReasonOff.
	Reason string
	// Tool is the AI tool the command runs under, when one is known.
	Tool string
	// Unread lists the tools whose model traffic is passing unread right now.
	Unread []UnreadTool
}

// UnreadTool is an AI tool whose model traffic is passing a proxy unread: where it
// is going, and why.
type UnreadTool struct{ Tool, Host, Reason string }

// The proxy's own words.
const (
	ReasonNotInPath  = "not_in_path"
	ReasonToolUnread = "tool_unread"
	ReasonOff        = "leak_protection_off"

	// Why a tool's traffic passes unread: it refuses the proxy's certificate, or
	// it sends its model traffic to a service the proxy does not read.
	UnreadCertificate = "tls_refused"
	UnreadElsewhere   = "model_host_elsewhere"
	// UnreadNotSupported: Phase has no reader for what the tool sends its own
	// service, so its model traffic is never read.
	UnreadNotSupported = "not_supported"
)

// ErrNotThroughTunnel means the question sent through the tunnel got no answer from
// Phase: the tunnel is not carrying this machine's traffic.
var ErrNotThroughTunnel = errors.New("the Phase tunnel did not carry the question to Phase")

// InterceptionTimeout bounds the question.
const InterceptionTimeout = 2 * time.Second

// Interception asks this proxy directly whether its interception is working for the
// calling command: the way to ask a proxy the command's own tool was started behind.
func (p Proxy) Interception(ctx context.Context) (Interception, error) {
	// The proxy is asked after it took a registration. Where it was found
	// restarting, or at an address nothing listens at any more, the
	// registration waited for it to come back, and its source finds it now.
	address := p.URL
	if address != "" {
		answer, err := askInterception(ctx, address)
		if !errors.Is(err, ErrNotListening) {
			return answer, err
		}
	}
	if p.source != nil {
		if found, ok := p.source.Find(); ok && found != "" && found != address {
			return askInterception(ctx, found)
		}
	}
	return Interception{}, ErrNotListening
}

func askInterception(ctx context.Context, address string) (Interception, error) {
	client, err := controlClient(address, dialTimeout, InterceptionTimeout)
	if err != nil {
		return Interception{}, err
	}
	return interceptionWith(ctx, client)
}

// tunnelClient reaches the control host the way any program's traffic leaves this
// machine: with no proxy settings, by the system's own resolver and routes. Only a
// tunnel that is capturing carries that to Phase. Tests replace it.
var tunnelClient = func() *http.Client {
	return &http.Client{
		Timeout: InterceptionTimeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       (&net.Dialer{Timeout: time.Second}).DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// InterceptionThroughTunnel asks whether interception is working by sending the
// question through the tunnel itself. An answer from Phase is the proof that the
// tunnel carries this machine's traffic at this moment; anything else is
// ErrNotThroughTunnel.
func InterceptionThroughTunnel(ctx context.Context) (Interception, error) {
	answer, err := interceptionWith(ctx, tunnelClient())
	if err != nil {
		return Interception{}, ErrNotThroughTunnel
	}
	return answer, nil
}

func interceptionWith(ctx context.Context, client *http.Client) (Interception, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	body, err := json.Marshal(remoteapi.InterceptionRequest{SchemaVersion: agentapi.SchemaVersion})
	if err != nil {
		return Interception{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, InterceptionTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, phaseproxy.ControlURL+"/v1/interception", bytes.NewReader(body))
	if err != nil {
		return Interception{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return Interception{}, unanswered(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Interception{}, errors.New("the Phase AI proxy could not say whether its interception is working")
	}
	var answer remoteapi.InterceptionResponse
	if json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&answer) != nil || answer.SchemaVersion != agentapi.SchemaVersion {
		return Interception{}, errors.New("the Phase AI proxy sent an answer this version of Phase does not read")
	}
	result := Interception{Working: answer.Working, Reason: answer.Reason, Tool: answer.Tool}
	for _, unread := range answer.Unread {
		result.Unread = append(result.Unread, UnreadTool{Tool: unread.Tool, Host: unread.Host, Reason: unread.Reason})
	}
	return result, nil
}
