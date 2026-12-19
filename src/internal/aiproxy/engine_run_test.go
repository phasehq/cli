package aiproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/agentapi"
	"github.com/phasehq/cli/internal/airuntime"
	phaseproxy "github.com/phasehq/cli/pkg/proxy"
)

// A command the engine runs is started once. When the config changes what it
// was given, the engine asks for the session of its next start and serves the
// same process again: nothing is started twice. A caller that gives it no way
// to renew gets the changed environment back, and the command is ended, as
// every caller did before.
func TestRunStartsItsCommandOnceAndRenewsItsSessionUnderIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in command is a POSIX shell")
	}
	exported := func(decoy string) map[string]any {
		return map[string]any{
			"schemaVersion": 1, "run": testRun, "configGeneration": 2, "configEnv": map[string]string{},
			"connections": []any{map[string]any{
				"grantId": "grant-metrics", "connectionId": "connection-metrics", "connectionName": "Metrics API",
				"credentialId": "connection-metrics", "credentialName": "Metrics API", "credentialProvider": "http",
				"credentialRevision": "1", "materialGeneration": "1.1", "serviceType": "http", "protocol": "http",
				"hosts":            []any{map[string]any{"match": "exact", "value": "metrics.internal.test", "port": 443}},
				"connectionConfig": map[string]any{"specVersion": 1, "preset": "bearer"}, "configEnv": map[string]string{},
				"injections": []any{map[string]any{
					"action": "set_header", "name": "Authorization", "valueFormat": "Bearer {value}",
					"valueFrom": map[string]any{"source": "credential", "field": "token"}, "whenAbsent": "attach",
				}},
				"identifiers": map[string]string{}, "decoyMaterial": map[string]string{"token": decoy},
				"agentEnv":            map[string]string{"METRICS_API_KEY": decoy},
				"environmentBindings": []any{map[string]any{"name": "METRICS_API_KEY", "action": "set", "source": "decoy", "sourceField": "token", "sensitive": true, "systemManaged": false}},
				"secretMaterial":      map[string]string{"token": "sk-live-metrics-0123456789abcdefg"},
				"authorization":       map[string]any{"version": 1, "mode": "connection", "accessMode": "allow", "state": "allowed"},
			}},
		}
	}
	empty := map[string]any{"schemaVersion": 1, "run": testRun, "configGeneration": 1, "configEnv": map[string]string{}, "connections": []any{}}
	for name, renews := range map[string]bool{"a session that can be renewed": true, "a session that cannot": false} {
		t.Run(name, func(t *testing.T) {
			var current atomic.Pointer[map[string]any]
			current.Store(&empty)
			console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/runtime/events/") {
					w.WriteHeader(http.StatusAccepted)
					_, _ = io.WriteString(w, `{"schemaVersion":1,"accepted":1,"duplicates":0}`)
					return
				}
				_ = json.NewEncoder(w).Encode(*current.Load())
			}))
			defer console.Close()
			client, err := agentapi.NewClient(console.URL, durableTestToken(), console.Client())
			if err != nil {
				t.Fatal(err)
			}
			ca, certPEM, _, err := phaseproxy.GenerateCA(24 * time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			bundlePath := filepath.Join(t.TempDir(), "ca-bundle.pem")
			if err := os.WriteFile(bundlePath, certPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			var renewals atomic.Int32
			var session func(map[string]any) *airuntime.ProxySession
			session = func(payload map[string]any) *airuntime.ProxySession {
				next := &airuntime.ProxySession{Envelope: testEnvelope(), Identity: leakTestIdentity, Config: decodeTestSession(t, payload), Client: client, CA: ca, CAPaths: phaseproxy.CAPaths{Certificate: bundlePath, Bundle: bundlePath}}
				if renews {
					next.Renew = func(context.Context) (*airuntime.ProxySession, error) {
						renewals.Add(1)
						return session(*current.Load()), nil
					}
				}
				return next
			}

			engine := New()
			engine.ListenAddress = unusedTestListenAddresses(t, "127.0.0.1")[0]
			engine.RefreshInterval = 20 * time.Millisecond
			engine.EventFlushInterval = 20 * time.Millisecond
			engine.EventSpoolDirectory = t.TempDir()
			engine.Stdout, engine.Stderr = io.Discard, io.Discard
			started := make(chan Endpoints, 8)
			engine.OnStarted = func(endpoints Endpoints) { started <- endpoints }
			pidFile := filepath.Join(t.TempDir(), "pid")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- engine.Run(ctx, session(empty), []string{"/bin/sh", "-c", `printf '%s\n' "$$" >> "$1"; while :; do sleep 0.05; done`, "stand-in", pidFile})
			}()
			nextStart := func() Endpoints {
				t.Helper()
				select {
				case endpoints := <-started:
					return endpoints
				case err := <-done:
					t.Fatalf("the run ended before its proxy started: %v", err)
				case <-time.After(10 * time.Second):
					t.Fatal("the proxy did not start")
				}
				return Endpoints{}
			}
			commandPID := func() int {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				for {
					payload, _ := os.ReadFile(pidFile)
					if lines := strings.Fields(string(payload)); len(lines) == 1 {
						pid, _ := strconv.Atoi(lines[0])
						return pid
					} else if len(lines) > 1 || time.Now().After(deadline) {
						t.Fatalf("the command was started %d times", len(lines))
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			alive := func(pid int) bool {
				process, err := os.FindProcess(pid)
				return err == nil && process.Signal(syscall.Signal(0)) == nil
			}
			gone := func(pid int) bool {
				deadline := time.Now().Add(5 * time.Second)
				for alive(pid) && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
				}
				return !alive(pid)
			}

			first := nextStart()
			pid := commandPID()
			changed := exported("sk-phx-decoy-metrics-0123456789abc")
			current.Store(&changed)
			if !renews {
				select {
				case err := <-done:
					if !errors.Is(err, airuntime.ErrSessionReprovisionRequired) {
						t.Fatalf("the run returned %v", err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("a changed environment did not end a run that cannot renew its session")
				}
				if !gone(pid) {
					t.Fatal("the command outlived its run")
				}
				return
			}
			second := nextStart()
			if second.ProxyAddress != first.ProxyAddress || second.ProxyURL.Reveal() != first.ProxyURL.Reveal() {
				t.Fatal("the proxy came back on another address or with another password")
			}
			if second.ProcessEnvironment.Set["METRICS_API_KEY"] != "sk-phx-decoy-metrics-0123456789abc" || first.ProcessEnvironment.Set["METRICS_API_KEY"] != "" {
				t.Fatal("the second start was not compiled from the changed config")
			}
			if commandPID() != pid || !alive(pid) || renewals.Load() != 1 {
				t.Fatalf("the command is not the one that was started (renewals: %d)", renewals.Load())
			}
			select {
			case err := <-done:
				t.Fatalf("a changed environment ended the run: %v", err)
			default:
			}
			// The caller's context ends the run, and the command with it.
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("the run returned %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the run did not end with its context")
			}
			if !gone(pid) {
				t.Fatal("the command outlived its run")
			}
		})
	}
}

// A command whose proxy could not be started again is stopped only for what
// is final: the login or the Agent's access is gone. Anything else is tried
// again for as long as the command lives, and a changed environment is no
// failure at all. The proxy's address cannot be lost: the run keeps it.
func TestOnlyWhatIsFinalStopsACommandWhoseProxyStartsAgain(t *testing.T) {
	for name, test := range map[string]struct {
		err  error
		want bool
	}{
		"access revoked":               {airuntime.ErrAccessRevoked, true},
		"access revoked, wrapped":      {fmt.Errorf("renew: %w", airuntime.ErrAccessRevoked), true},
		"the login is gone":            {airuntime.ErrAuthenticationRequired, true},
		"the Console answers 401":      {&agentapi.Error{StatusCode: http.StatusUnauthorized}, true},
		"the Console's code under 403": {&agentapi.Error{StatusCode: http.StatusForbidden, Code: airuntime.AccessRevokedCode}, true},
		"the Console is down":          {&agentapi.Error{StatusCode: http.StatusBadGateway}, false},
		"rate limited":                 {&agentapi.Error{StatusCode: http.StatusTooManyRequests, Retryable: true}, false},
		"another Workflow's":           {&agentapi.Error{StatusCode: http.StatusForbidden, Code: "agent_workflow_forbidden"}, false},
		"no answer at all":             {errors.New("Agent runtime request failed: connection refused"), false},
		"a config that cannot be used": {errors.New("reject unsafe Agent environment"), false},
		"a changed environment":        {fmt.Errorf("%w: environment changed", airuntime.ErrSessionReprovisionRequired), false},
		"the fetch was given up":       {context.Canceled, false},
	} {
		if got := endsCommand(test.err); got != test.want {
			t.Errorf("%s: endsCommand = %t, want %t", name, got, test.want)
		}
	}
}

// One start's listener gives the address back to the run when it is closed:
// the address stays bound, a connection made meanwhile is kept waiting, and
// the next start's listener accepts it.
func TestAStartsListenerLeavesTheRunsAddressBound(t *testing.T) {
	child := &managedChild{}
	defer child.releaseAddress()
	first, err := child.listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := first.Addr().String()
	accepted := make(chan error, 1)
	go func() {
		_, err := first.Accept()
		accepted <- err
	}()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-accepted:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("the closed start's Accept returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing a start's listener did not end its Accept")
	}
	// Nothing else can take the address between two starts.
	if squatter, err := net.Listen("tcp", address); err == nil {
		_ = squatter.Close()
		t.Fatal("the run's address was free between two starts of the proxy")
	}
	// A client that connects meanwhile is not refused.
	waiting, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		t.Fatalf("a connection made between two starts was refused: %v", err)
	}
	defer waiting.Close()
	second, err := child.listen(address)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if second.Addr().String() != address {
		t.Fatalf("the next start listens on %s, not %s", second.Addr(), address)
	}
	served := make(chan error, 1)
	go func() {
		conn, err := second.Accept()
		if conn != nil {
			_ = conn.Close()
		}
		served <- err
	}()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("the next start did not accept the waiting connection: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting connection was never accepted")
	}
}

// An interrupt between two starts of the proxy ends the run as one during a
// start does: with nothing to report.
func TestAnInterruptBetweenTwoStartsReportsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := interrupted(ctx); err != nil {
		t.Fatalf("interrupted = %v", err)
	}
	expired, release := context.WithTimeout(context.Background(), 0)
	defer release()
	<-expired.Done()
	if err := interrupted(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a deadline that passed = %v", err)
	}
}

// A second proxy on an address another one holds says what to do about it.
func TestAProxyAddressInUseIsSaidInWords(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	address := held.Addr().String()
	want := "Phase's proxy address " + address + " is already in use: another phase ai run or phase ai exec is open on this machine, and one Phase proxy runs at a time. Close that one, then run this again."
	for name, child := range map[string]*managedChild{"a run": nil, "a managed child": {}} {
		listener, err := listenProxy(child, address)
		if err == nil {
			listener.Close()
			t.Fatalf("%s: listened on an address in use", name)
		}
		if err.Error() != want {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
