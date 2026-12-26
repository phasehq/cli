package aiproxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/remoteapi"
	"github.com/phasehq/cli/pkg/censor"
)

// What this build does when a model host starts carrying conversation content
// in a way it does not today. Claude Code's one WebSocket on api.anthropic.com
// is dictation's, which carries audio; the others here stand in for one that
// an update of the tool brings tomorrow. What the proxy can read there it
// replaces as it does anywhere. What it cannot goes on as it came, and on
// that host counts against the tool, so an Agent's commands under it are
// handed no values for a minute (leakHostRule.CountUnread).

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

// packed is conversation content a tool compressed itself: bytes that are not
// text and show nothing of the value in them.
func packed(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	// Enough around the value that it is packed with the rest and not stored
	// as it is, which a few bytes on their own would be.
	_, _ = writer.Write([]byte(`{"type":"tool_result","content":"` + strings.Repeat("the build log says nothing new. ", 200) + `KEY=` + leakSecretOne + `"}`))
	_ = writer.Close()
	if bytes.Contains(out.Bytes(), []byte(leakSecretOne)) {
		t.Fatal("the value shows in the compressed bytes: this would test nothing")
	}
	return out.Bytes()
}

// claudeUnread is Claude Code listed as unread on Anthropic's host for reason.
func claudeUnread(reason string) []remoteapi.UnreadTool {
	return []remoteapi.UnreadTool{{Tool: "claude", Host: "api.anthropic.com", Reason: reason}}
}

// answersBehind is what the rig's proxy says of its interception to a command
// run under tool, were it the proxy phase ai run started that tool behind.
func (r *leakRig) answersBehind(t *testing.T, tool string) remoteapi.InterceptionResponse {
	t.Helper()
	r.proxy.control.harness, r.proxy.control.tool = true, tool
	return askInterception(t, r.proxy, "127.0.0.1:50001")
}

// A WebSocket is read on every path of a model host, whatever frame its text
// comes in: the rule is the host's, not a path's or a protocol's. Text that
// was read counts against nobody.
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
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("text that was read counts against a tool: %+v", unread)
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

// A message the tool compressed itself is bytes that are not text and show
// nothing. It still goes out as it came: the proxy has no reader for it. On
// Anthropic's host it now counts against the tool, so a command under Claude
// Code is handed no values, while another tool's command and one no tool
// started go ahead and are told.
func TestAMessageTheToolPackedItselfPassesAndCountsAgainstTheTool(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	peer := rig.openWebSocket(t, "api.anthropic.com", "/v9/a-path-that-does-not-exist-today")
	_ = peer.conn.SetDeadline(time.Now().Add(10 * time.Second))

	message := packed(t)
	if _, err := peer.conn.Write(clientFrame(true, wsOpBinary, message)); err != nil {
		t.Fatal(err)
	}
	if got := nextMessage(t, peer); got.opcode != wsOpBinary || !bytes.Equal(got.payload, message) {
		t.Fatalf("the message was changed or stopped: opcode %d, %d bytes", got.opcode, len(got.payload))
	}
	want := claudeUnread(leakReasonMessageBinary)
	if unread := rig.guard.passing.list(); !reflect.DeepEqual(unread, want) {
		t.Fatalf("unread tools = %+v, want %+v", unread, want)
	}
	if answer := rig.answersBehind(t, "claude"); answer.Working || answer.Reason != InterceptionToolUnread || !reflect.DeepEqual(answer.Unread, want) {
		t.Fatalf("a command under the tool that sent it: %+v", answer)
	}
	for _, tool := range []string{"codex", ""} {
		if answer := rig.answersBehind(t, tool); !answer.Working || !reflect.DeepEqual(answer.Unread, want) {
			t.Fatalf("a command under %q: %+v", tool, answer)
		}
	}
	if status := rig.leakStatus(t); !reflect.DeepEqual(status.UnreadTools, want) {
		t.Fatalf("status: %+v", status.UnreadTools)
	}
}

// The same in a request body: an encoding the proxy does not undo (here two
// at once) is sent on as it came, and counts against the tool.
func TestABodyInAnEncodingThatIsNotUndonePassesAndCountsAgainstTheTool(t *testing.T) {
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
	want := claudeUnread(leakReasonUndecodable)
	if unread := rig.guard.passing.list(); !reflect.DeepEqual(unread, want) {
		t.Fatalf("unread tools = %+v, want %+v", unread, want)
	}
	if answer := rig.answersBehind(t, "claude"); answer.Working || answer.Reason != InterceptionToolUnread {
		t.Fatalf("a command under the tool that sent it: %+v", answer)
	}
}

// A body that is not text, a file that is not text in a form for one, goes on
// as it came and counts against the tool on Anthropic's host.
func TestABodyThatIsNotTextPassesAndCountsAgainstTheTool(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	form := append([]byte("--edge\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.bin\"\r\n\r\n"), packed(t)...)
	form = append(form, "\r\n--edge--\r\n"...)
	request, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/files", bytes.NewReader(form))
	request.Header.Set("Content-Type", "multipart/form-data; boundary=edge")
	if status := doRequest(t, rig.client(rig.phaseRoots), request); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if got := rig.lastReceived().body; !bytes.Equal(got, form) {
		t.Fatal("the body was changed or stopped")
	}
	if unread, want := rig.guard.passing.list(), claudeUnread(leakReasonBodyBinary); !reflect.DeepEqual(unread, want) {
		t.Fatalf("unread tools = %+v, want %+v", unread, want)
	}
}

// Only Anthropic's host counts what is not read. On every other host the same
// bytes pass exactly as they did: Codex's own tools pack what they send to
// chatgpt.com, and its commands must go on being handed values.
func TestOnlyAnthropicsHostCountsWhatIsNotRead(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	message := packed(t)

	peer := rig.openWebSocket(t, "chatgpt.com", "/backend-api/codex/a-path-that-does-not-exist-today")
	_ = peer.conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := peer.conn.Write(clientFrame(true, wsOpBinary, message)); err != nil {
		t.Fatal(err)
	}
	if got := nextMessage(t, peer); got.opcode != wsOpBinary || !bytes.Equal(got.payload, message) {
		t.Fatalf("the message was changed or stopped: opcode %d, %d bytes", got.opcode, len(got.payload))
	}
	for _, target := range []string{"https://chatgpt.com/backend-api/codex/responses", "https://api.openai.com/v1/responses"} {
		for encoding, body := range map[string][]byte{"": message, "gzip, gzip": message} {
			request, _ := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
			if encoding != "" {
				request.Header.Set("Content-Encoding", encoding)
			}
			if status := doRequest(t, rig.client(rig.phaseRoots), request); status != http.StatusOK {
				t.Fatalf("%s with encoding %q: status %d", target, encoding, status)
			}
			if got := rig.lastReceived().body; !bytes.Equal(got, body) {
				t.Fatalf("%s with encoding %q: the body was changed or stopped", target, encoding)
			}
		}
	}
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("a tool is said to be unread: %+v", unread)
	}
	for _, tool := range []string{"codex", "claude"} {
		if answer := rig.answersBehind(t, tool); !answer.Working {
			t.Fatalf("a command under %s: %+v", tool, answer)
		}
	}
}

// What Claude Code sends Anthropic's host on an ordinary day counts nothing:
// its requests, which are JSON, and dictation's audio, which is the one thing
// there that is not text and has a path of its own in the rule.
func TestDictationAndOrdinaryRequestsCountNothing(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})

	peer := rig.openWebSocket(t, "api.anthropic.com", "/api/ws/speech_to_text/voice_stream")
	_ = peer.conn.SetDeadline(time.Now().Add(10 * time.Second))
	audio := bytes.Repeat([]byte{0x00, 0x00, 0xf4, 0xff, 0x13, 0x00, 0x9c, 0x80}, 400)
	for name, frame := range map[string]struct {
		opcode  byte
		payload []byte
	}{
		"audio":       {wsOpBinary, audio},
		"keeping it":  {wsOpText, []byte(`{"type":"KeepAlive"}`)},
		"more audio":  {wsOpBinary, audio[:1024]},
		"the closing": {wsOpText, []byte(`{"type":"CloseStream"}`)},
	} {
		if _, err := peer.conn.Write(clientFrame(true, frame.opcode, frame.payload)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := nextMessage(t, peer); got.opcode != frame.opcode || !bytes.Equal(got.payload, frame.payload) {
			t.Fatalf("%s was changed or stopped: opcode %d, %d bytes", name, got.opcode, len(got.payload))
		}
	}
	for path, body := range map[string][]byte{
		"/v1/messages":             anthropicBody("the build passed"),
		"/v1/messages?beta=true":   gzipBytes(t, anthropicBody("the build passed")),
		"/api/event_logging/batch": []byte(`{"events":[]}`),
		"/api/oauth/claude_cli":    []byte("grant_type=refresh_token"),
	} {
		request, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com"+path, bytes.NewReader(body))
		if strings.Contains(path, "beta") {
			request.Header.Set("Content-Encoding", "gzip")
		}
		if status := doRequest(t, rig.client(rig.phaseRoots), request); status != http.StatusOK {
			t.Fatalf("%s: status %d", path, status)
		}
	}
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("an ordinary day counts against a tool: %+v", unread)
	}
	if answer := rig.answersBehind(t, "claude"); !answer.Working {
		t.Fatalf("a command under Claude Code: %+v", answer)
	}
}

// What could not be read counts each time it happens, whether or not there is
// anybody to report it to or anything new to say of it, and for a minute from
// the last time. No network is used: the clock is the test's.
func TestWhatCouldNotBeReadCountsForAMinuteFromTheLastTime(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	now := time.Now()
	rig.guard.passing.now = func() time.Time { return now }
	unreadOn := func(host string) *leakScan {
		scan := rig.guard.newScan(rig.guard.inspects(proxyFlow("claude"), host, 443), leakProtocolHTTP, censor.ScanOptions{})
		scan.leaveUnread(leakReasonOverLimit, leakScopeRequest)
		return scan
	}
	working := func() bool { return rig.answersBehind(t, "claude").Working }

	if !working() {
		t.Fatal("not working before anything went unread")
	}
	rig.guard.countUnread(unreadOn("api.anthropic.com"))
	if working() {
		t.Fatal("working just after something went unread")
	}
	// The second time is one a proxy with nobody to report to sees.
	now = now.Add(50 * time.Second)
	quiet := &httpProxy{leak: rig.guard}
	request := httptest.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", nil)
	quiet.emitLeakEvent(nil, request, "api.anthropic.com", 443, unreadOn("api.anthropic.com"), 0, now)
	now = now.Add(50 * time.Second)
	if working() {
		t.Fatal("working 50 seconds after the last time something went unread")
	}
	now = now.Add(11 * time.Second)
	if !working() {
		t.Fatal("not working a minute after the last time something went unread")
	}

	// A scan that read everything counts nothing, and neither does one on a
	// host whose rule does not count.
	read := unreadOn("api.anthropic.com")
	read.leaveUnread("", "")
	rig.guard.countUnread(read)
	rig.guard.countUnread(unreadOn("chatgpt.com"))
	rig.guard.countUnread(unreadOn("api.openai.com"))
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("counted against a tool: %+v", unread)
	}
}

// Content a tool packed and then wrote as text is still looked into: a base64
// run in a JSON string is decoded, gzip in it is inflated, and a value found
// there has the whole run replaced.
func TestAValuePackedThenWrittenAsTextInJSONIsFound(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	run := base64.StdEncoding.EncodeToString(packed(t))
	for name, content := range map[string]string{
		"the run alone":             run,
		"the run with words around": "the tool wrote " + run + " and stopped",
	} {
		request, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(anthropicBody(content)))
		request.Header.Set("Content-Type", "application/json")
		if status := doRequest(t, rig.client(rig.phaseRoots), request); status != http.StatusOK {
			t.Fatalf("%s: status %d", name, status)
		}
		if got := rig.lastReceived().body; bytes.Contains(got, []byte(run)) || !bytes.Contains(got, []byte("ph:secret:stripe")) {
			t.Fatalf("%s reached the provider with the run in it, or with no placeholder: %d bytes", name, len(got))
		}
	}
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("a tool is said to be unread: %+v", unread)
	}
}

// The limit of that. A string that is base64 and nothing else, of 16 KiB or
// more, is taken for an image or a file and is not decoded, so a value packed
// inside one goes out. It is text, so it counts against nobody either.
func TestALongPackedRunInJSONIsNotLookedInto(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	// Filler that does not compress much, so the packed run is a long one.
	noise := make([]byte, 24<<10)
	_, _ = rand.New(rand.NewSource(7)).Read(noise)
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	_, _ = writer.Write([]byte(hex.EncodeToString(noise) + " KEY=" + leakSecretOne))
	_ = writer.Close()
	run := base64.StdEncoding.EncodeToString(out.Bytes())
	if len(run) < 16<<10 || bytes.Contains(out.Bytes(), []byte(leakSecretOne)) {
		t.Fatalf("the run is %d characters, or shows the value: this would test nothing", len(run))
	}
	body := anthropicBody(run)
	request, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if status := doRequest(t, rig.client(rig.phaseRoots), request); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if got := rig.lastReceived().body; !bytes.Equal(got, body) {
		t.Fatal("the body was changed or stopped")
	}
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("a tool is said to be unread: %+v", unread)
	}
}

// The table marks one host, and one path of it where bytes that are not text
// are expected.
func TestOnlyAnthropicsRuleCountsUnread(t *testing.T) {
	for _, harness := range defaultLeakHosts {
		for _, rule := range harness.Hosts {
			if want := rule.Host == "api.anthropic.com"; rule.CountUnread != want {
				t.Errorf("%s, %s: CountUnread = %v", harness.Harness, rule.Host, rule.CountUnread)
			}
			if !rule.CountUnread && len(rule.BinaryPaths) != 0 {
				t.Errorf("%s, %s: paths for bytes that are not text on a host that counts nothing", harness.Harness, rule.Host)
			}
		}
	}
	if !reflect.DeepEqual(anthropicAPIHost.BinaryPaths, []string{"/api/ws/speech_to_text/"}) {
		t.Errorf("Anthropic's paths for bytes that are not text: %v", anthropicAPIHost.BinaryPaths)
	}
}

// A request is read whatever its method: a tool that moved its conversation
// from POST to another one would be read as before.
func TestARequestIsReadWhateverItsMethod(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	registerLeakValues(t, rig.guard, map[string]string{"stripe": leakSecretOne})
	client := rig.client(rig.phaseRoots)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodGet, "QUERY"} {
		request, _ := http.NewRequest(method, "https://api.anthropic.com/v9/a-path-that-does-not-exist-today", bytes.NewReader(anthropicBody("key "+leakSecretOne)))
		request.Header.Set("Content-Type", "application/json")
		before := rig.receivedCount()
		if status := doRequest(t, client, request); status != http.StatusOK {
			t.Fatalf("%s: status %d", method, status)
		}
		if rig.receivedCount() != before+1 {
			t.Fatalf("%s: the provider got no request", method)
		}
		if got := rig.lastReceived().body; bytes.Contains(got, []byte(leakSecretOne)) || !bytes.Contains(got, []byte("ph:secret:stripe")) {
			t.Fatalf("%s reached the provider as %q", method, got)
		}
	}
	if unread := rig.guard.passing.list(); len(unread) != 0 {
		t.Fatalf("a tool is said to be unread: %+v", unread)
	}
}
