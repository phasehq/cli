package aiproxy

import (
	"bufio"
	"io"
	"net/http"

	"github.com/phasehq/cli/internal/agentapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// wsGuardUnreadReason is what the client is told when a message could not be
// inspected.
const wsGuardUnreadReason = "Phase blocked a message: it could not be inspected to rule out credential minting."

// relayGuardedWebSocket carries a WebSocket opened on a path the Connection's
// secret guard lists GraphQL fields for. The server's frames go back
// untouched; each message of the client's is checked before any of it is
// sent. Whichever side ends first ends both.
func (p *httpProxy) relayGuardedWebSocket(clientReader *bufio.Reader, client io.WriteCloser, upstream io.ReadWriteCloser, request *http.Request, bound *binding, fields []agentapi.SecretGuardGraphQLField) {
	downstream := &wsDownstream{client: client}
	done := make(chan struct{}, 2)
	go func() { downstream.relay(upstream); done <- struct{}{} }()
	go func() {
		p.pumpGuardFrames(clientReader, upstream, downstream, request, bound, fields)
		done <- struct{}{}
	}()
	<-done
	_ = client.Close()
	_ = upstream.Close()
	<-done
}

// pumpGuardFrames copies the client's frames upstream, holding each message
// until its last frame has arrived so the secret guard can read it whole
// (phaseproxy.GraphQLMessageBlocked). A message that names a guarded field,
// and one the guard cannot read (compressed, too long, in too many frames, not
// JSON), ends the WebSocket: the client is sent a close frame that says why,
// and none of the message is sent. Control frames go out as they come. It
// returns when the client side ends, a write upstream fails, or a message is
// refused.
func (p *httpProxy) pumpGuardFrames(reader *bufio.Reader, upstream io.Writer, downstream *wsDownstream, request *http.Request, bound *binding, fields []agentapi.SecretGuardGraphQLField) {
	var held [][]byte
	var message []byte
	compressed := false
	for {
		frame, err := readWSFrameHeader(reader)
		if err != nil {
			return
		}
		if frame.opcode >= wsOpClose {
			if frame.length > 125 {
				return
			}
			if _, err := upstream.Write(frame.raw); err != nil {
				return
			}
			if _, err := io.CopyN(upstream, reader, int64(frame.length)); err != nil {
				return
			}
			continue
		}
		if uint64(len(message))+frame.length > phaseproxy.GraphQLInspectionLimit || len(held) >= maxLeakFrames {
			p.blockGuardMessage(request, bound, nil, upstream, downstream)
			return
		}
		payload := make([]byte, frame.length)
		if _, err := io.ReadFull(reader, payload); err != nil {
			return
		}
		raw := append(append(make([]byte, 0, len(frame.raw)+len(payload)), frame.raw...), payload...)
		if frame.masked {
			unmaskWS(payload, frame.mask)
		}
		held = append(held, raw)
		message = append(message, payload...)
		compressed = compressed || frame.rsv1
		if !frame.fin {
			continue
		}
		// The compression offer is removed from the handshake, so a compressed
		// message is from a client that compressed anyway.
		var blocked *phaseproxy.CredentialMintingBlock
		inspectErr := error(phaseproxy.ErrMintingInspectionUnavailable)
		if !compressed {
			blocked, inspectErr = phaseproxy.GraphQLMessageBlocked(message, fields)
		}
		if blocked != nil || inspectErr != nil {
			p.blockGuardMessage(request, bound, blocked, upstream, downstream)
			return
		}
		for _, chunk := range held {
			if _, err := upstream.Write(chunk); err != nil {
				return
			}
		}
		held, message, compressed = nil, nil, false
	}
}

// blockGuardMessage ends a WebSocket over a message the secret guard refused;
// blocked is nil for one it could not read. The message's frames were held, so
// the service has seen none of them and is told only that the client is going
// away.
func (p *httpProxy) blockGuardMessage(request *http.Request, bound *binding, blocked *phaseproxy.CredentialMintingBlock, upstream io.Writer, downstream *wsDownstream) {
	told := wsGuardUnreadReason
	if blocked != nil {
		told = "Phase blocked a message: it would mint a new credential (" + blocked.Operation + ")."
	}
	if p.events != nil {
		p.events.Emit(p.guardMessageEvent(request, bound, blocked))
	}
	downstream.close(wsClosePolicyViolation, told)
	if frame, err := maskedClientFrame(wsOpClose, wsClosePayload(wsCloseGoingAway, "")); err == nil {
		_, _ = upstream.Write(frame)
	}
}

// guardMessageEvent is the event of a refused message: the one a refused
// request of the same kind records (enforceSecretGuard).
func (p *httpProxy) guardMessageEvent(request *http.Request, bound *binding, blocked *phaseproxy.CredentialMintingBlock) agentapi.Event {
	operation, reason := "", reasonCredentialMintingBlocked
	if blocked != nil {
		operation, reason = blocked.Operation, codeAccessPolicyBlocked
	}
	details := p.policyDetails(bound.connection, request, agentapi.ClassCredentialMinting, operation, phaseproxy.SecretGuardRule)
	event := makeEvent(bound, request, "block", "denied", reason, http.StatusForbidden, 0, bound.connection.PrimaryInjectionAction())
	event.Detail = policyEventDetail(details, bound.connection)
	return event
}

// guardedWebSocketFields returns the GraphQL fields the secret guard holds a
// WebSocket on this request to, or nil for one it does not read.
func guardedWebSocketFields(request *http.Request, bound *binding) []agentapi.SecretGuardGraphQLField {
	if bound == nil || request == nil || !validWebSocketRequest(request) {
		return nil
	}
	return phaseproxy.GraphQLGuardFields(bound.connection, request.URL)
}
