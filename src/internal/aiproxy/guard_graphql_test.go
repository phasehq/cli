package aiproxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// railwayLikeConnection is a packaged GraphQL service on the test host: every
// call is a POST to one path, and the guard names the fields that mint.
func railwayLikeConnection() map[string]any {
	connection := customConnectionPayload(customDecoyToken, customLiveToken)
	connection["serviceType"], connection["credentialProvider"] = "railway", "railway"
	connection["hosts"] = []any{map[string]any{"match": "exact", "value": "api.example.test", "port": 443, "path": "/graphql/*"}}
	delete(connection, "injections")
	connection["injection"] = bearerAttachInjection()
	return connection
}

func graphQLCall(body string) *http.Request {
	request, _ := http.NewRequest(http.MethodPost, "https://api.example.test/graphql/v2", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+customDecoyToken)
	return request
}

func TestSecretGuardReadsAGraphQLCall(t *testing.T) {
	_, proxy, upstream := policyProxy(t, railwayLikeConnection())

	ordinary := processThrough(proxy, graphQLCall(`{"query":"{ me { id } }"}`))
	if ordinary.failure != nil || upstream.calls.Load() != 1 || upstream.last.Load().Header.Get("Authorization") != "Bearer "+customLiveToken {
		t.Fatalf("an ordinary query was not forwarded with the credential: %+v", ordinary.failure)
	}

	minted := processThrough(proxy, graphQLCall(`{"query":"mutation { apiTokenCreate(input: {name: \"x\"}) }"}`))
	if minted.failure == nil || upstream.calls.Load() != 1 {
		t.Fatal("a Railway API token was minted")
	}
	status, headers, envelope := failureEnvelope(t, minted.failure)
	details, _ := envelope["details"].(map[string]any)
	message, _ := envelope["message"].(string)
	if status != http.StatusForbidden || headers.Get("X-Phase-Error-Code") != "agent_access_policy_blocked" ||
		details["rule"] != "secret_guard" || details["class"] != "credential_minting" || details["operation"] != "Railway API token" ||
		details["path"] != "/graphql/v2" || !strings.Contains(message, "Railway API token") || !strings.Contains(message, "mint a new credential") {
		t.Fatalf("secret guard answer = %v", envelope)
	}

	// What cannot be read is refused, and the answer says what to change.
	compressed := graphQLCall(`{"query":"{ me { id } }"}`)
	compressed.Header.Set("Content-Encoding", "gzip")
	unread := processThrough(proxy, compressed)
	if unread.failure == nil || upstream.calls.Load() != 1 {
		t.Fatal("a compressed GraphQL call was forwarded")
	}
	_, headers, envelope = failureEnvelope(t, unread.failure)
	message, _ = envelope["message"].(string)
	if headers.Get("X-Phase-Error-Code") != "credential_minting_uninspectable" || unread.event.Reason != reasonCredentialMintingBlocked ||
		message != "Phase could not inspect this request to rule out credential minting: its body is compressed. Send it uncompressed." {
		t.Fatalf("answer for an unreadable call = %v, event %+v", envelope, unread.event)
	}
}

// A WebSocket opened on a guarded GraphQL path is one the guard reads, so no
// compression is offered for it. One opened anywhere else keeps its offer.
func TestGuardedWebSocketHandshakeOffersNoCompression(t *testing.T) {
	handshake := func(target string) *http.Request {
		request, _ := http.NewRequest(http.MethodGet, target, nil)
		request.Header.Set("Connection", "Upgrade")
		request.Header.Set("Upgrade", "websocket")
		request.Header.Set("Sec-WebSocket-Version", "13")
		request.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		request.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits")
		request.Header.Set("Sec-WebSocket-Protocol", "graphql-transport-ws")
		request.Header.Set("Authorization", "Bearer "+customDecoyToken)
		return request
	}
	_, proxy, upstream := policyProxy(t, railwayLikeConnection())
	tunnel := &tunnelAuthentication{}
	result := proxy.process(handshake("https://api.example.test/graphql/v2"), tunnel)
	if result.failure != nil {
		t.Fatalf("the handshake was stopped: %+v", result.failure)
	}
	result.response.Body.Close()
	sent := upstream.last.Load()
	if sent.Header.Get("Sec-WebSocket-Extensions") != "" || sent.Header.Get("Upgrade") != "websocket" ||
		sent.Header.Get("Sec-WebSocket-Protocol") != "graphql-transport-ws" || sent.Header.Get("Authorization") != "Bearer "+customLiveToken {
		t.Fatalf("handshake sent on = %v", sent.Header)
	}

	// A custom Connection has no GraphQL rules: its WebSocket is not read.
	_, plainProxy, plainUpstream := policyProxy(t, customConnectionPayload(customDecoyToken, customLiveToken))
	result = plainProxy.process(handshake("https://api.example.test/v1/stream"), tunnel)
	if result.failure != nil {
		t.Fatalf("the handshake was stopped: %+v", result.failure)
	}
	result.response.Body.Close()
	if plainUpstream.last.Load().Header.Get("Sec-WebSocket-Extensions") == "" {
		t.Fatal("the compression offer was removed from a WebSocket the guard does not read")
	}
}

type guardedSocket struct {
	proxy      *httpProxy
	bound      *binding
	request    *http.Request
	fields     []agentapi.SecretGuardGraphQLField
	upstream   bytes.Buffer
	client     lockedBuffer
	downstream *wsDownstream
}

func newGuardedSocket(t *testing.T) *guardedSocket {
	t.Helper()
	_, proxy, _ := policyProxy(t, railwayLikeConnection())
	socket := &guardedSocket{proxy: proxy, bound: bindingFor(t, railwayLikeConnection())}
	socket.request, _ = http.NewRequest(http.MethodGet, "https://api.example.test/graphql/v2", nil)
	socket.request.Header.Set("Connection", "Upgrade")
	socket.request.Header.Set("Upgrade", "websocket")
	socket.request.Header.Set("Sec-WebSocket-Version", "13")
	socket.request.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	socket.fields = guardedWebSocketFields(socket.request, socket.bound)
	if len(socket.fields) == 0 {
		t.Fatal("the WebSocket is not one the guard reads")
	}
	socket.downstream = &wsDownstream{client: &socket.client}
	return socket
}

// pump runs the client's frames through the guard and returns once it stops.
func (s *guardedSocket) pump(frames ...[]byte) {
	s.proxy.pumpGuardFrames(bufio.NewReader(bytes.NewReader(bytes.Join(frames, nil))), &s.upstream, s.downstream, s.request, s.bound, s.fields)
}

// closedFor returns the reason of the close frame the client was sent, or ""
// when it was sent none.
func (s *guardedSocket) closedFor(t *testing.T) string {
	t.Helper()
	sent := s.client.bytes()
	if len(sent) == 0 {
		return ""
	}
	if len(sent) < 4 || sent[0] != 0x80|wsOpClose || int(sent[1]) != len(sent)-2 || binary.BigEndian.Uint16(sent[2:4]) != wsClosePolicyViolation {
		t.Fatalf("the client was sent % x", sent)
	}
	return string(sent[4:])
}

func TestGuardedWebSocketPassesOrdinaryMessagesAsTheyCame(t *testing.T) {
	socket := newGuardedSocket(t)
	subscribe := []byte(`{"id":"1","type":"subscribe","payload":{"query":"subscription { deploymentLogs(deploymentId: \"d\") { message } }"}}`)
	frames := [][]byte{
		clientFrame(true, wsOpText, []byte(`{"type":"connection_init","payload":{}}`)),
		clientFrame(false, wsOpText, subscribe[:40]),
		clientFrame(true, 0x9, []byte("ping")),
		clientFrame(true, wsOpContinuation, subscribe[40:]),
		clientFrame(true, wsOpText, nil),
		clientFrame(true, wsOpBinary, []byte(`{"type":"ping"}`)),
		clientFrame(true, wsOpClose, wsClosePayload(1000, "")),
	}
	socket.pump(frames...)
	// A control frame between a message's frames goes out at once, ahead of
	// the message it interrupted; everything else is byte for byte.
	want := bytes.Join([][]byte{frames[0], frames[2], frames[1], frames[3], frames[4], frames[5], frames[6]}, nil)
	if !bytes.Equal(socket.upstream.Bytes(), want) {
		t.Fatalf("the service was sent\n% x\nwant\n% x", socket.upstream.Bytes(), want)
	}
	if reason := socket.closedFor(t); reason != "" {
		t.Fatalf("the WebSocket was closed: %s", reason)
	}
}

func TestGuardedWebSocketEndsOverAMessageThatMints(t *testing.T) {
	mutation := []byte(`{"id":"2","type":"subscribe","payload":{"query":"mutation { apiTokenCreate(input: {name: \"x\"}) }"}}`)
	// The field's name is cut in two by the frame boundary.
	cut := bytes.Index(mutation, []byte("TokenCreate"))
	first := clientFrame(true, wsOpText, []byte(`{"type":"connection_init"}`))
	for name, frames := range map[string][][]byte{
		"whole":                  {clientFrame(true, wsOpText, mutation)},
		"in two frames":          {clientFrame(false, wsOpText, mutation[:cut]), clientFrame(true, wsOpContinuation, mutation[cut:])},
		"as a binary message":    {clientFrame(true, wsOpBinary, mutation)},
		"the name in an escape":  {clientFrame(true, wsOpText, bytes.Replace(mutation, []byte("apiTokenCreate"), []byte(`apiTokenCreate`), 1))},
		"in the query of a ping": {clientFrame(true, wsOpText, []byte(`{"type":"ping","payload":{"x":"{\"query\":\"mutation { projectTokenCr\\u0065ate }\"}"}}`))},
	} {
		socket := newGuardedSocket(t)
		socket.pump(append([][]byte{first}, append(frames, clientFrame(true, wsOpText, []byte(`{"type":"ping"}`)))...)...)
		// The service saw the message before it, none of the refused one,
		// nothing after it, and a close that says only that the client left.
		sent := socket.upstream.Bytes()
		if !bytes.HasPrefix(sent, first) {
			t.Fatalf("%s: the service was sent % x", name, sent)
		}
		rest := bufio.NewReader(bytes.NewReader(sent[len(first):]))
		fin, opcode, payload, err := readFrame(rest)
		if err != nil || !fin || opcode != wsOpClose || len(payload) != 2 || binary.BigEndian.Uint16(payload) != wsCloseGoingAway || rest.Buffered() != 0 {
			t.Fatalf("%s: after the first message the service was sent % x", name, sent[len(first):])
		}
		if reason := socket.closedFor(t); !strings.HasPrefix(reason, "Phase blocked a message: it would mint a new credential (Railway ") {
			t.Fatalf("%s: the client was told %q", name, reason)
		}
	}
}

func TestGuardedWebSocketEndsOverAMessageItCannotRead(t *testing.T) {
	compressed := clientFrame(true, wsOpText, []byte(`{"type":"ping"}`))
	compressed[0] |= 0x40
	tooLong := []byte{0x80 | wsOpText, 0x80 | 127}
	tooLong = binary.BigEndian.AppendUint64(tooLong, phaseproxy.GraphQLInspectionLimit+1)
	tooLong = append(tooLong, 1, 2, 3, 4)
	var tooMany [][]byte
	for range maxLeakFrames {
		tooMany = append(tooMany, clientFrame(false, wsOpText, nil))
	}
	tooMany = append(tooMany, clientFrame(true, wsOpContinuation, []byte(`{}`)))
	for name, frames := range map[string][][]byte{
		"a compressed message":            {compressed},
		"a message that is not JSON":      {clientFrame(true, wsOpText, []byte("subscribe"))},
		"a message over the bound":        {tooLong},
		"a message in too many frames":    tooMany,
		"a stored query":                  {clientFrame(true, wsOpText, []byte(`{"type":"subscribe","payload":{"extensions":{"persistedQuery":{"sha256Hash":"abc"}}}}`))},
		"a second frame over the bound":   {clientFrame(false, wsOpText, []byte(`{"a":"`)), tooLong},
		"compressed in its first frame":   {append([]byte{0x40 | wsOpText}, clientFrame(false, wsOpText, []byte(`{"type":`))[1:]...), clientFrame(true, wsOpContinuation, []byte(`"ping"}`))},
		"two JSON values in one message":  {clientFrame(true, wsOpText, []byte(`{"type":"ping"}{"type":"ping"}`))},
		"a message of one opening brace":  {clientFrame(true, wsOpText, []byte(`{`))},
		"JSON with a comment in front":    {clientFrame(true, wsOpText, []byte(`/* */{"type":"ping"}`))},
		"a single-quoted, non-JSON query": {clientFrame(true, wsOpText, []byte(`{'query':'mutation { x }'}`))},
	} {
		socket := newGuardedSocket(t)
		socket.pump(frames...)
		fin, opcode, payload, err := readFrame(bufio.NewReader(bytes.NewReader(socket.upstream.Bytes())))
		if err != nil || !fin || opcode != wsOpClose || binary.BigEndian.Uint16(payload) != wsCloseGoingAway {
			t.Fatalf("%s: the service was sent % x", name, socket.upstream.Bytes())
		}
		if reason := socket.closedFor(t); reason != wsGuardUnreadReason {
			t.Fatalf("%s: the client was told %q", name, reason)
		}
	}
	if len(wsGuardUnreadReason) > 123 {
		t.Fatal("the reason does not fit a close frame")
	}
}

// A refused message is recorded as a refused request of its kind is.
func TestGuardedWebSocketRefusalIsRecordedLikeARefusedCall(t *testing.T) {
	socket := newGuardedSocket(t)
	blocked := socket.proxy.guardMessageEvent(socket.request, socket.bound, &phaseproxy.CredentialMintingBlock{Operation: "Railway API token"})
	if blocked.Reason != codeAccessPolicyBlocked || blocked.ProxyDecision != "block" || blocked.Outcome != "denied" || blocked.StatusCode != http.StatusForbidden ||
		!reflect.DeepEqual(blocked.Detail, map[string]any{
			"connectionId": "connection-example", "connectionName": "Example API", "class": "credential_minting",
			"method": "GET", "path": "/graphql/v2", "rule": "secret_guard", "operation": "Railway API token",
		}) {
		t.Fatalf("event = %+v", blocked)
	}
	unread := socket.proxy.guardMessageEvent(socket.request, socket.bound, nil)
	if _, named := unread.Detail["operation"]; named || unread.Reason != reasonCredentialMintingBlocked || unread.ProxyDecision != "block" {
		t.Fatalf("event = %+v", unread)
	}
}

// A WebSocket the guard has no fields for is not one it reads.
func TestGuardedWebSocketFieldsNeedAWebSocketOnAGuardedPath(t *testing.T) {
	socket := newGuardedSocket(t)
	plain, _ := http.NewRequest(http.MethodGet, "https://api.example.test/graphql/v2", nil)
	if guardedWebSocketFields(plain, socket.bound) != nil || guardedWebSocketFields(socket.request, nil) != nil {
		t.Fatal("a request that opens no WebSocket, or one with no Connection, has fields")
	}
	custom := bindingFor(t, customConnectionPayload(customDecoyToken, customLiveToken))
	if guardedWebSocketFields(socket.request, custom) != nil {
		t.Fatal("a Connection with no GraphQL rules has fields")
	}
	// A server mounted at the guarded path answers for what lies under it.
	for _, path := range []string{"/graphql", "/graphql/", "/graphql/v2/anything", "/GraphQL/v2;x/y"} {
		under := socket.request.Clone(socket.request.Context())
		under.URL.Path, under.URL.RawPath = path, ""
		if len(guardedWebSocketFields(under, socket.bound)) == 0 {
			t.Errorf("a WebSocket opened on %s is not read", path)
		}
	}
	elsewhere := socket.request.Clone(socket.request.Context())
	elsewhere.URL.Path, elsewhere.URL.RawPath = "/graphqlx/v2", ""
	if guardedWebSocketFields(elsewhere, socket.bound) != nil {
		t.Fatal("a WebSocket on another path has fields")
	}
}

// The whole path: a WebSocket opened through the proxy on a guarded GraphQL
// path carries ordinary messages, and ends over one that mints.
func TestGuardedWebSocketThroughTheProxy(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	rig.proxy.state.bindings = []*binding{bindingFor(t, railwayLikeConnection())}
	peer := rig.openWebSocket(t, "api.example.test", "/graphql/v2")

	initial := `{"type":"connection_init","payload":{}}`
	peer.send(t, clientFrame(true, wsOpText, []byte(initial)))
	if message, open := peer.received(t); !open || message.opcode != wsOpText || string(message.payload) != initial {
		t.Fatalf("the service got %q", message.payload)
	}
	mutation := []byte(`{"id":"1","type":"subscribe","payload":{"query":"mutation { projectTokenCreate(input: {}) }"}}`)
	peer.send(t, clientFrame(false, wsOpText, mutation[:30]))
	peer.send(t, clientFrame(true, wsOpContinuation, mutation[30:]))
	message, open := peer.received(t)
	if !open || message.opcode != wsOpClose || len(message.payload) != 2 || binary.BigEndian.Uint16(message.payload) != wsCloseGoingAway {
		t.Fatalf("the service got opcode %d: %q", message.opcode, message.payload)
	}
	_, opcode, payload, err := readFrame(peer.reader)
	if err != nil || opcode != wsOpClose || binary.BigEndian.Uint16(payload) != wsClosePolicyViolation ||
		string(payload[2:]) != "Phase blocked a message: it would mint a new credential (Railway project token)." {
		t.Fatalf("the client got opcode %d: %q (%v)", opcode, payload, err)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		rig.mu.Lock()
		var recorded *agentapi.Event
		for index := range rig.shipped {
			if rig.shipped[index].Reason == codeAccessPolicyBlocked {
				recorded = &rig.shipped[index]
			}
		}
		rig.mu.Unlock()
		if recorded != nil {
			if recorded.ProxyDecision != "block" || recorded.Detail["operation"] != "Railway project token" || recorded.Detail["rule"] != "secret_guard" {
				t.Fatalf("event = %+v", recorded)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the refusal was not recorded")
		}
	}
}

// A service that selects compression the proxy did not offer would carry
// frames the guard cannot read, so the WebSocket is not opened.
func TestGuardedWebSocketRefusesAnExtensionItDidNotOffer(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	rig.proxy.state.bindings = []*binding{bindingFor(t, railwayLikeConnection())}
	offered := make(chan string, 1)
	rig.upstream = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offered <- r.Header.Get("Sec-WebSocket-Extensions")
		connection, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer connection.Close()
		_, _ = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Accept: " + webSocketAccept(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
		_ = buffered.Flush()
		_, _ = buffered.Discard(1)
	})
	conn := connectThroughProxy(t, rig, "api.example.test", rig.phaseRoots)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = conn.Write([]byte("GET /graphql/v2 HTTP/1.1\r\nHost: api.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Key: MDEyMzQ1Njc4OWFiY2RlZg==\r\n\r\n"))
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-offered; got != "" {
		t.Fatalf("the compression offer reached the service: %q", got)
	}
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("the client got %d", response.StatusCode)
	}
}
