package aiproxy

import (
	"bufio"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// oddlyShapedRequests are requests whose method, authority or path the Console
// would refuse in an event, or that hold a credential-shaped value. extra is
// put in each as a header line.
func oddlyShapedRequests(extra string) []string {
	return []string{
		"GET http://api.example.test/AKIA0123456789ABCDEF HTTP/1.1\r\nHost: api.example.test\r\n" + extra + "\r\n",
		"GET! http://api.example.test/ HTTP/1.1\r\nHost: api.example.test\r\n" + extra + "\r\n",
		"GET / HTTP/1.1\r\nHost: " + strings.Repeat("h", 513) + "\r\n" + extra + "\r\n",
		"GET http://api.example.test/ HTTP/1.0\r\n" + extra + "\r\n",
		strings.Repeat("M", 33) + " http://api.example.test/ HTTP/1.1\r\nHost: api.example.test\r\n" + extra + "\r\n",
	}
}

// sendRaw writes one request to the proxy as written and returns the status
// line of the answer.
func sendRaw(t *testing.T, address, raw string) string {
	t.Helper()
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := connection.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	status, err := bufio.NewReader(connection).ReadString('\n')
	if err != nil {
		t.Fatalf("request %q: %v", raw, err)
	}
	return status
}

// Anyone who can reach the listener can send a request without the proxy's
// password, and a program started before the proxy was replaced sends its old
// one with every call. Each is answered 407 and leaves no event: nothing is
// kept on disk for it and nothing is sent to the Console, however the request
// was shaped.
func TestRequestsWithoutTheProxyPasswordAreRefusedAndLeaveNoEvent(t *testing.T) {
	client, shipped := eventConsole(t)
	state, err := newRuntimeStateWithCapability(emptyProxySession(t, client, "spool-capability"), "spool-runtime-capability")
	if err != nil {
		t.Fatal(err)
	}
	defer state.destroy()
	spoolDirectory := t.TempDir()
	events, err := newEventBuffer(state, time.Hour, spoolDirectory, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Stop()
	proxy := httptest.NewServer(&httpProxy{state: state, events: events, lockdown: true})
	defer proxy.Close()

	stale := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("phase:the-password-of-an-earlier-proxy")) + "\r\n"
	for _, extra := range []string{"", stale} {
		for _, raw := range oddlyShapedRequests(extra) {
			if status := sendRaw(t, proxy.Listener.Addr().String(), raw); !strings.Contains(status, "407") {
				t.Fatalf("request %q: status %q", raw, status)
			}
		}
	}
	// The answer says what it always said.
	request := httptest.NewRequest(http.MethodGet, "http://api.example.test/", nil)
	response := httptest.NewRecorder()
	(&httpProxy{state: state, events: events}).ServeHTTP(response, request)
	if response.Code != http.StatusProxyAuthRequired || response.Header().Get("X-Phase-Error-Code") != "invalid_runtime_capability" ||
		response.Header().Get("Proxy-Authenticate") != `Basic realm="Phase Agent session"` || response.Header().Get(eventIDHeader) != "" ||
		!strings.Contains(response.Body.String(), `"code":"invalid_runtime_capability"`) ||
		!strings.Contains(response.Body.String(), `"message":"A valid Phase AI runtime capability is required."`) {
		t.Fatalf("refusal: status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}

	if files := spoolJSONFiles(t, spoolDirectory); len(files) != 0 {
		t.Fatalf("refusals for a missing password spooled %d events, want none", len(files))
	}
	if err := events.Stop(); err != nil {
		t.Fatal(err)
	}
	if recorded := shipped(); len(recorded) != 0 {
		t.Fatalf("refusals for a missing password were recorded: %+v", recorded)
	}
	select {
	case fatal := <-state.fatal:
		t.Fatalf("requests without the password stopped the proxy: %v", fatal)
	default:
	}
}
