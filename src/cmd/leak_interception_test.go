package cmd

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/phasehq/cli/internal/leakguard"
	"github.com/phasehq/cli/internal/remoteapi"
	"github.com/phasehq/cli/pkg/phase"
)

// An Agent is handed secret values when Phase's interception is working, and
// nothing is asked about the command: who started it, or why.
func TestAnAgentIsHandedValuesWhileInterceptionWorks(t *testing.T) {
	withHookRuntimeDirectory(t)
	directory := withTunnelStateDirectory(t)
	noSession(t)
	engine, engineURL := newLeakControlProxy(t)
	engineProxyState(t, directory, engineURL, os.Getpid())
	warnings := captureLeakWarnings(t)
	agent := phase.SecretsBackend(&phase.AgentBackend{})

	// The tunnel carries the question to the engine, and nothing is passing unread.
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); err != nil || warnings.Len() != 0 {
		t.Fatalf("with the tunnel carrying this machine's traffic: %v %q", err, warnings.String())
	}
	// A personal login is never asked about.
	asked := engine.questionsAsked()
	if err := protectSecrets(context.Background(), nil, leakTestSecrets); err != nil || engine.questionsAsked() != asked {
		t.Fatalf("a personal login: %v, %d questions", err, engine.questionsAsked()-asked)
	}
	// The tunnel stops carrying it: the question gets no answer from Phase.
	tunnelCaptures(t, false)
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); !errors.Is(err, errLeakTunnelNotCapturing) {
		t.Fatalf("with the tunnel carrying nothing: %v", err)
	}
	tunnelCaptures(t, true)

	// The command runs under a tool whose model traffic is passing unread.
	refusing := remoteapi.UnreadTool{Tool: "codex", Host: "chatgpt.com", Reason: leakguard.UnreadCertificate}
	engine.answers(remoteapi.InterceptionResponse{Reason: leakguard.ReasonToolUnread, Tool: "codex", Unread: []remoteapi.UnreadTool{refusing}})
	err := protectSecrets(context.Background(), agent, leakTestSecrets)
	if err == nil || !strings.Contains(err.Error(), "Phase is not reading Codex's model traffic right now") ||
		!strings.Contains(err.Error(), "does not trust Phase's certificate") || !strings.Contains(err.Error(), "chatgpt.com") ||
		!strings.Contains(err.Error(), "no secret values were handed out") || strings.Count(err.Error(), "\n") != 0 {
		t.Fatalf("a command of a tool that refuses the certificate: %v", err)
	}
	elsewhere := remoteapi.UnreadTool{Tool: "claude", Host: "bedrock-runtime.us-east-1.amazonaws.com", Reason: leakguard.UnreadElsewhere}
	engine.answers(remoteapi.InterceptionResponse{Reason: leakguard.ReasonToolUnread, Tool: "claude", Unread: []remoteapi.UnreadTool{elsewhere, refusing}})
	err = protectSecrets(context.Background(), agent, leakTestSecrets)
	if err == nil || !strings.Contains(err.Error(), "Claude Code's model traffic") || !strings.Contains(err.Error(), "bedrock-runtime.us-east-1.amazonaws.com, which Phase cannot read") {
		t.Fatalf("a command of a tool pointed at another model service: %v", err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("a refused command also warned: %q", warnings.String())
	}

	// A command no tool started, while a tool elsewhere on the machine passes
	// unread: it goes ahead, and says which tool its values are not kept from.
	engine.answers(remoteapi.InterceptionResponse{Working: true, Unread: []remoteapi.UnreadTool{refusing}})
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); err != nil {
		t.Fatalf("a command no tool started: %v", err)
	}
	if got := warnings.String(); !strings.HasPrefix(got, "Phase: Codex's model traffic is not being read (it does not trust Phase's certificate") || strings.Count(got, "\n") != 1 {
		t.Fatalf("its warning: %q", got)
	}
}

// A proxy in the command's environment is not, by that alone, in the tool's path:
// a harness's hooks give every command one. The proxy says which it is.
func TestOnlyAProxyInThePathCounts(t *testing.T) {
	hookDirectory := withHookRuntimeDirectory(t)
	withTunnelStateDirectory(t)
	noSession(t)
	captureLeakWarnings(t)
	agent := phase.SecretsBackend(&phase.AgentBackend{})
	// Only the hook proxy runs, and no tool was started behind it.
	hook, hookURL := newLeakControlProxy(t)
	hook.reads(false, leakguard.ReasonNotInPath)
	hookProxyState(t, hookDirectory, hookURL, os.Getpid())
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); !errors.Is(err, errLeakModelTrafficUnread) {
		t.Fatalf("with only the hook proxy: %v", err)
	}
	// A session whose proxy the tool was started behind, by phase ai run.
	session, sessionURL := newLeakControlProxy(t)
	environment := map[string]string{"PHASE_AI_ENABLED": "1", "HTTPS_PROXY": sessionURL}
	previous := leakguard.Environment
	leakguard.Environment = func(key string) string { return environment[key] }
	t.Cleanup(func() { leakguard.Environment = previous })
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); err != nil {
		t.Fatalf("behind the proxy of phase ai run: %v", err)
	}
	// The same, with leak protection turned off in it.
	session.reads(false, leakguard.ReasonOff)
	if err := protectSecrets(context.Background(), agent, leakTestSecrets); !errors.Is(err, errLeakProtectionOff) {
		t.Fatalf("with leak protection off: %v", err)
	}
}

func TestWhatARefusedAgentIsTold(t *testing.T) {
	unread := leakguard.Interception{Reason: leakguard.ReasonToolUnread, Tool: "opencode", Unread: []leakguard.UnreadTool{{Tool: "opencode", Host: "opencode.ai", Reason: "hello_not_mirrored"}}}
	for name, test := range map[string]struct {
		refusal interceptionRefusal
		want    string
	}{
		"nothing took the values":              {interceptionRefusal{}, errLeakModelTrafficUnread.Error()},
		"the tunnel carried nothing":           {interceptionRefusal{tunnel: true}, errLeakTunnelNotCapturing.Error()},
		"leak protection off":                  {interceptionRefusal{off: true, tunnel: true}, errLeakProtectionOff.Error()},
		"the tool is unread, said first":       {interceptionRefusal{unread: &unread, tunnel: true, off: true}, "Phase is not reading OpenCode's model traffic right now: its connection to opencode.ai was handed on unread. So no secret values were handed out. Run phase status to see why."},
		"the tool sent what could not be read": {interceptionRefusal{unread: &leakguard.Interception{Reason: leakguard.ReasonToolUnread, Tool: "claude", Unread: []leakguard.UnreadTool{{Tool: "claude", Host: "api.anthropic.com", Reason: "message_binary"}}}}, "Phase is not reading Claude Code's model traffic right now: something it sent to api.anthropic.com could not be read, reason message_binary. So no secret values were handed out. Values are handed out again once a minute has passed without that happening."},
		"a tool listed under another name":     {interceptionRefusal{unread: &leakguard.Interception{Reason: leakguard.ReasonToolUnread, Tool: "claude"}}, errLeakModelTrafficUnread.Error()},
	} {
		if got := test.refusal.err().Error(); got != test.want {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := leakToolName("some-new-tool"); got != "some-new-tool" {
		t.Errorf("a tool with no name of its own: %q", got)
	}
}
