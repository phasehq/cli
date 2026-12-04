package aiproxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/remoteapi"
)

func TestWhichHostsAreModelServicesTheProxyDoesNotRead(t *testing.T) {
	for host, want := range map[string]string{
		"bedrock-runtime.us-east-1.amazonaws.com":          "Amazon Bedrock",
		"bedrock-runtime-fips.us-gov-west-1.amazonaws.com": "Amazon Bedrock",
		"Bedrock-Runtime.eu-west-1.amazonaws.com.":         "Amazon Bedrock",
		"bedrock-mantle.us-east-1.api.aws":                 "Amazon Bedrock",
		"us-east5-aiplatform.googleapis.com":               "Google Vertex AI",
		"aiplatform.googleapis.com":                        "Google Vertex AI",
		"my-resource.openai.azure.com":                     "Azure",
		"my-resource.services.ai.azure.com":                "Azure",
		"s3.us-east-1.amazonaws.com":                       "",
		"sts.amazonaws.com":                                "",
		"storage.googleapis.com":                           "",
		"notbedrock.example.com":                           "",
		"api.anthropic.com":                                "",
		"":                                                 "",
	} {
		if got := modelServiceElsewhere(host); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}

func TestAToolIsUnreadWhileItsConnectionIsOpenAndAMinuteAfter(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	unread := newUnreadTools()
	unread.now = func() time.Time { return now }
	if got := unread.list(); len(got) != 0 {
		t.Fatalf("at the start: %+v", got)
	}
	first := unread.passing("codex", "ChatGPT.com.", leakReasonTLSRefused)
	second := unread.passing("codex", "chatgpt.com", leakReasonTLSRefused)
	elsewhere := unread.passing("claude", "bedrock-runtime.us-east-1.amazonaws.com", leakReasonElsewhere)
	// A connection of no known tool is not kept.
	unread.passing("", "chatgpt.com", leakReasonTLSRefused)()
	want := []remoteapi.UnreadTool{
		{Tool: "claude", Host: "bedrock-runtime.us-east-1.amazonaws.com", Reason: leakReasonElsewhere},
		{Tool: "codex", Host: "chatgpt.com", Reason: leakReasonTLSRefused},
	}
	if got := unread.list(); !reflect.DeepEqual(got, want) {
		t.Fatalf("with three connections open: %+v", got)
	}
	// Hours later the connections are still open, and so the tools still unread.
	now = now.Add(3 * time.Hour)
	first()
	first()
	if got := unread.list(); !reflect.DeepEqual(got, want) {
		t.Fatalf("with one of two closed, twice: %+v", got)
	}
	second()
	elsewhere()
	if got := unread.list(); len(got) != 0 {
		t.Fatalf("with every connection long closed: %+v", got)
	}
	// One that just opened and closed still counts for a minute.
	unread.passing("codex", "chatgpt.com", leakReasonTLSRefused)()
	if got := unread.list(); len(got) != 1 {
		t.Fatalf("just after one closed: %+v", got)
	}
	now = now.Add(unreadPeriod)
	if got := unread.list(); len(got) != 0 {
		t.Fatalf("a minute after: %+v", got)
	}
	var none *unreadTools
	none.passing("codex", "chatgpt.com", leakReasonTLSRefused)()
	if none.list() != nil {
		t.Error("a proxy with no leak protection lists unread tools")
	}
}

// ask is POST /v1/interception from a loopback address.
func askInterception(t *testing.T, proxy *httpProxy, from string) remoteapi.InterceptionResponse {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "http://phase.invalid/v1/interception", strings.NewReader(`{"schemaVersion":1}`))
	request.Header.Set("Content-Type", "application/json")
	request.RemoteAddr = from
	setProxyCapability(request, "runtime-test")
	recorder := httptest.NewRecorder()
	proxy.ServeHTTP(recorder, request)
	var answer remoteapi.InterceptionResponse
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &answer) != nil {
		t.Fatalf("interception: %d %s", recorder.Code, recorder.Body.String())
	}
	return answer
}

func TestInterceptionWorksOnlyForAProxyInThePath(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	rig.proxy.flows = newFlowNotes()
	rig.proxy.control.flows = rig.proxy.flows

	// Asked directly, a proxy no tool was started behind is in nobody's path: the
	// engine of phase up reached around its tunnel, and the proxy a harness's
	// hooks keep running.
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50001"); answer.Working || answer.Reason != InterceptionNotInPath {
		t.Fatalf("asked directly: %+v", answer)
	}
	// The same question brought by the tunnel, from a command no tool started
	// and from one Claude Code started.
	closed := rig.proxy.flows.noteControl("127.0.0.1:50002", "")
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50002"); !answer.Working || answer.Tool != "" {
		t.Fatalf("through the tunnel, with no tool above: %+v", answer)
	}
	closed()
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50002"); answer.Working {
		t.Fatalf("from an address the tunnel is done with: %+v", answer)
	}
	defer rig.proxy.flows.noteControl("127.0.0.1:50003", "claude")()
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50003"); !answer.Working || answer.Tool != "claude" {
		t.Fatalf("through the tunnel, from a tool's command: %+v", answer)
	}
	// A note is for a loopback address, and its tool is a plain name.
	rig.proxy.flows.noteControl("192.0.2.1:50004", "claude")
	rig.proxy.flows.noteControl("127.0.0.1:50005", "not a tool's name")
	for _, from := range []string{"192.0.2.1:50004", "127.0.0.1:50005"} {
		if answer := askInterception(t, rig.proxy, from); answer.Working {
			t.Errorf("from %s: %+v", from, answer)
		}
	}

	// A proxy phase ai run started an AI tool behind is in that tool's path.
	rig.proxy.control.harness, rig.proxy.control.tool = true, "codex"
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50001"); !answer.Working || answer.Tool != "codex" {
		t.Fatalf("behind the proxy of phase ai run: %+v", answer)
	}
}

func TestInterceptionIsNotWorkingForAToolThatPassesUnread(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	rig.proxy.flows = newFlowNotes()
	rig.proxy.control.flows = rig.proxy.flows
	defer rig.proxy.flows.noteControl("127.0.0.1:50010", "claude")()
	defer rig.proxy.flows.noteControl("127.0.0.1:50011", "codex")()
	defer rig.proxy.flows.noteControl("127.0.0.1:50012", "")()

	// Codex keeps refusing the proxy's certificate: its next connection is
	// handed to the service unread, which is how a real one gets there.
	flow := tunnelFlow("codex")
	match := rig.guard.inspects(flow, "chatgpt.com", 443)
	kept := rig.guard.memoryOf(match)
	kept.handshakes.note(match.key, false)
	if kept.handshakes.note(match.key, false) == 0 {
		t.Fatal("two refusals opened no window")
	}
	raw := rig.connectAs(t, "chatgpt.com", &flow)
	want := []remoteapi.UnreadTool{{Tool: "codex", Host: "chatgpt.com", Reason: leakReasonTLSRefused}}
	deadline := time.Now().Add(5 * time.Second)
	for !reflect.DeepEqual(rig.guard.passing.list(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("the connection handed on unread was never recorded: %+v", rig.guard.passing.list())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Its own command is refused, and told why.
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50011"); answer.Working || answer.Reason != InterceptionToolUnread || !reflect.DeepEqual(answer.Unread, want) {
		t.Fatalf("a command of the tool that passes unread: %+v", answer)
	}
	// Another tool's command, and one no tool started, go ahead, and are told
	// which tool is passing unread.
	for _, from := range []string{"127.0.0.1:50010", "127.0.0.1:50012"} {
		if answer := askInterception(t, rig.proxy, from); !answer.Working || !reflect.DeepEqual(answer.Unread, want) {
			t.Fatalf("from %s: %+v", from, answer)
		}
	}
	if status := rig.leakStatus(t); !reflect.DeepEqual(status.UnreadTools, want) {
		t.Fatalf("status: %+v", status.UnreadTools)
	}
	_ = raw.Close()

	// A tool pointed at a model service nothing reads, as a tunnel reports it.
	engine := &Engine{runtime: &engineRuntime{leak: rig.guard}}
	if !engine.ModelServiceElsewhere("bedrock-runtime.us-east-1.amazonaws.com") || engine.ModelServiceElsewhere("api.anthropic.com") {
		t.Fatal("which hosts are model services elsewhere")
	}
	ended := engine.NoteElsewhere("claude", "bedrock-runtime.us-east-1.amazonaws.com")
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50010"); answer.Working || answer.Reason != InterceptionToolUnread {
		t.Fatalf("a command of a tool pointed elsewhere: %+v", answer)
	}
	ended()
}

// Grok Build (Cursor, as it was named) is a tool the table knows and reads no
// host of: a command it runs is handed no values wherever the proxy sits, and
// nobody else is told of it or held back by it.
func TestInterceptionIsNeverWorkingForAToolWhoseHostsAreNotRead(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	rig.proxy.flows = newFlowNotes()
	rig.proxy.control.flows = rig.proxy.flows
	defer rig.proxy.flows.noteControl("127.0.0.1:50020", "cursor")()
	defer rig.proxy.flows.noteControl("127.0.0.1:50021", "claude")()
	defer rig.proxy.flows.noteControl("127.0.0.1:50022", "")()

	want := []remoteapi.UnreadTool{{Tool: "cursor", Host: "cursor.sh", Reason: leakReasonNotSupported}}
	// Through a tunnel that is capturing, with nothing passing unread.
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50020"); answer.Working || answer.Reason != InterceptionToolUnread || answer.Tool != "cursor" || !reflect.DeepEqual(answer.Unread, want) {
		t.Fatalf("a command under Grok Build, through the tunnel: %+v", answer)
	}
	for _, from := range []string{"127.0.0.1:50021", "127.0.0.1:50022"} {
		if answer := askInterception(t, rig.proxy, from); !answer.Working || len(answer.Unread) != 0 {
			t.Fatalf("from %s: %+v", from, answer)
		}
	}
	// It is no connection passing unread: status has nothing to warn of.
	if status := rig.leakStatus(t); len(status.UnreadTools) != 0 || !reflect.DeepEqual(status.UnreadHosts, neverReadHosts) {
		t.Fatalf("status: %+v", status)
	}
	// Behind the proxy phase ai run started it with, under either of its names.
	for _, label := range []string{"cursor-agent", "grok"} {
		rig.proxy.control.harness, rig.proxy.control.tool = true, rig.guard.hosts.toolFor(label)
		if answer := askInterception(t, rig.proxy, "127.0.0.1:50001"); answer.Working || answer.Reason != InterceptionToolUnread || !reflect.DeepEqual(answer.Unread, want) {
			t.Fatalf("behind the proxy of phase ai run -- %s: %+v", label, answer)
		}
	}
	// Its hosts go on as they came: nothing is read, and nothing is replaced.
	if rig.guard.inspects(proxyFlow("cursor"), "api2.cursor.sh", 443) != nil || rig.guard.inspects(tunnelFlow("cursor"), "api2.cursor.sh", 443) != nil {
		t.Fatal("a host of Grok Build's is read")
	}
}

func TestInterceptionIsNotWorkingWithLeakProtectionOff(t *testing.T) {
	rig := newLeakRig(t, leakModeOff)
	rig.proxy.control.harness = true
	if answer := askInterception(t, rig.proxy, "127.0.0.1:50001"); answer.Working || answer.Reason != InterceptionOff {
		t.Fatalf("%+v", answer)
	}
}

func TestTheInterceptionRouteTakesOnlyItsOwnRequest(t *testing.T) {
	rig := newLeakRig(t, leakModeCensor)
	for name, test := range map[string]struct {
		contentType, body string
		status            int
		code              string
	}{
		"no content type":    {"", `{"schemaVersion":1}`, http.StatusUnsupportedMediaType, "invalid_control_content_type"},
		"another version":    {"application/json", `{"schemaVersion":2}`, http.StatusBadRequest, "invalid_interception_request"},
		"a field of its own": {"application/json", `{"schemaVersion":1,"tool":"claude","working":true}`, http.StatusBadRequest, "invalid_interception_request"},
		"not json":           {"application/json", `claude`, http.StatusBadRequest, "invalid_interception_request"},
	} {
		recorder := controlCall(rig.proxy, http.MethodPost, "/v1/interception", test.contentType, []byte(test.body))
		if recorder.Code != test.status || errorCode(recorder) != test.code {
			t.Errorf("%s: %d %s", name, recorder.Code, recorder.Body.String())
		}
	}
	if recorder := controlCall(rig.proxy, http.MethodGet, "/v1/interception", "", nil); recorder.Code != http.StatusNotFound {
		t.Errorf("GET: %d", recorder.Code)
	}
	rig.proxy.control.leak = nil
	if recorder := controlCall(rig.proxy, http.MethodPost, "/v1/interception", "application/json", []byte(`{"schemaVersion":1}`)); recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("with no leak protection: %d", recorder.Code)
	}
}
