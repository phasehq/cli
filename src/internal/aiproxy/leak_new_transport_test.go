package aiproxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"
)

// What this build does when a model host starts carrying conversation content
// in a way it does not today. api.anthropic.com has no WebSocket; the ones
// here stand in for one that an update of the tool brings tomorrow. The tests
// pin what happens, so that changing it is a choice.

// nextMessage is the next message the provider got on a WebSocket.
func nextMessage(t *testing.T, peer *wsPeer) wsMessage {
	t.Helper()
	select {
	case message, open := <-peer.messages:
		if !open {
			t.Fatal("the WebSocket ended")
		}
		return message
	case <-time.After(5 * time.Second):
		t.Fatal("the provider did not get a message")
	}
	return wsMessage{}
}

// A WebSocket is read on every path of a model host, whatever frame its text
// comes in: the rule is the host's, not a path's or a protocol's.
func TestAWebSocketThatAppearsOnAModelHostIsReadOnAnyPath(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	peer := rig.openWebSocket(t, "api.anthropic.com", "/v9/a-path-that-does-not-exist-today")
	_ = peer.conn.SetDeadline(time.Now().Add(10 * time.Second))

	for name, frame := range map[string][]byte{
		"JSON in a text frame":      clientFrame(true, wsOpText, []byte(`{"type":"tool_result","content":"KEY=`+leakSecretOne+`"}`)),
		"JSON in a binary frame":    clientFrame(true, wsOpBinary, []byte(`{"type":"tool_result","content":"KEY=`+leakSecretOne+`"}`)),
		"text that is not JSON":     clientFrame(true, wsOpText, []byte("KEY="+leakSecretOne)),
		"text in pieces":            append(clientFrame(false, wsOpText, []byte("KEY="+leakSecretOne[:9])), clientFrame(true, wsOpContinuation, []byte(leakSecretOne[9:]))...),
		"text in a binary frame":    clientFrame(true, wsOpBinary, []byte("KEY="+leakSecretOne)),
		"JSON with the value twice": clientFrame(true, wsOpText, []byte(`["`+leakSecretOne+`","`+leakSecretOne+`"]`)),
	} {
		if _, err := peer.conn.Write(frame); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := nextMessage(t, peer).payload
		if bytes.Contains(got, []byte(leakSecretOne)) || !bytes.Contains(got, []byte("ph:secret:stripe")) {
			t.Fatalf("%s reached the provider as %q", name, got)
		}
	}
}

// A value written some other way inside bytes that are not text is still
// found: base64, hex and the other forms the index holds are looked for in
// bytes as they are in text. Such bytes cannot be rewritten, so the message is
// stopped and the WebSocket ends.
func TestAnEncodedValueInBytesThatAreNotTextEndsTheWebSocket(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	peer := rig.openWebSocket(t, "api.anthropic.com", "/v9/a-path-that-does-not-exist-today")
	_ = peer.conn.SetDeadline(time.Now().Add(10 * time.Second))

	encoded := append([]byte{0x00, 0xff}, base64.StdEncoding.EncodeToString([]byte("KEY="+leakSecretOne))...)
	if _, err := peer.conn.Write(clientFrame(true, wsOpBinary, encoded)); err != nil {
		t.Fatal(err)
	}
	if got := nextMessage(t, peer); got.opcode != wsOpClose {
		t.Fatalf("the provider got the message: %q", got.payload)
	}
}

// The gap. A message the tool compressed itself is bytes that are not text
// and show nothing: it goes out, nothing is reported, and no tool is said to
// be unread, so an Agent is still handed values. A WebSocket that carried its
// messages this way would pass.
func TestAMessageTheToolCompressedItselfPassesAndNothingSaysSo(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	peer := rig.openWebSocket(t, "api.anthropic.com", "/v9/a-path-that-does-not-exist-today")
	_ = peer.conn.SetDeadline(time.Now().Add(10 * time.Second))

	var packed bytes.Buffer
	writer := gzip.NewWriter(&packed)
	// Enough around the value that it is packed with the rest and not stored
	// as it is, which a few bytes on their own would be.
	_, _ = writer.Write([]byte(`{"type":"tool_result","content":"` + strings.Repeat("the build log says nothing new. ", 200) + `KEY=` + leakSecretOne + `"}`))
	_ = writer.Close()
	if bytes.Contains(packed.Bytes(), []byte(leakSecretOne)) {
		t.Fatal("the value shows in the compressed bytes: this would test nothing")
	}
	if _, err := peer.conn.Write(clientFrame(true, wsOpBinary, packed.Bytes())); err != nil {
		t.Fatal(err)
	}
	if got := nextMessage(t, peer); got.opcode != wsOpBinary || !bytes.Equal(got.payload, packed.Bytes()) {
		t.Fatalf("the message was changed or stopped: opcode %d, %d bytes", got.opcode, len(got.payload))
	}
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("a tool is said to be unread: %+v", unread)
	}
}

// The same gap in a request body: an encoding the proxy does not undo (here
// two at once) is sent on as it came. It is reported as unread, and that
// report does not reach the question an Agent's values are decided by.
func TestABodyInAnEncodingThatIsNotUndonePassesAndAnAgentIsStillHandedValues(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	twice := anthropicBody("key " + leakSecretOne)
	for range 2 {
		var buffer bytes.Buffer
		writer := gzip.NewWriter(&buffer)
		_, _ = writer.Write(twice)
		_ = writer.Close()
		twice = buffer.Bytes()
	}
	if bytes.Contains(twice, []byte(leakSecretOne)) {
		t.Fatal("the value shows in the compressed bytes: this would test nothing")
	}
	request, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(twice))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip, gzip")
	if status := doRequest(t, rig.client(rig.phaseRoots), request); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if got := rig.lastReceived().body; !bytes.Equal(got, twice) {
		t.Fatal("the body was changed or stopped")
	}
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("a tool is said to be unread: %+v", unread)
	}
}
