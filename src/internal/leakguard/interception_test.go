package leakguard

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/phasehq/cli/internal/remoteapi"
)

// throughTunnelTo has the control host reached at a test server, as a capturing
// tunnel would carry it to Phase, or nowhere.
func throughTunnelTo(t *testing.T, address string) {
	t.Helper()
	previous := tunnelClient
	tunnelClient = func() *http.Client {
		return &http.Client{Timeout: InterceptionTimeout, Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if address == "" {
					return nil, errors.New("no such host")
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
		}}
	}
	t.Cleanup(func() { tunnelClient = previous })
}

func TestTheQuestionIsSentThroughTheTunnelWithNoProxySettings(t *testing.T) {
	var asked atomic.Int32
	answer := remoteapi.InterceptionResponse{SchemaVersion: 1, Working: true, Tool: "claude", Unread: []remoteapi.UnreadTool{{Tool: "codex", Host: "chatgpt.com", Reason: UnreadCertificate}}}
	phase := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		// As it leaves a program with no proxy settings: a plain request for the
		// control host, with no capability of the proxy's in it.
		if r.Method != http.MethodPost || r.Host != "phase.invalid" || r.URL.Path != "/v1/interception" || r.Header.Get("Proxy-Authorization") != "" {
			http.Error(w, "not the question", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	defer phase.Close()
	// A proxy in the environment must not carry the question: it is how the
	// tunnel is tested, and the tunnel alone.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	throughTunnelTo(t, phase.Listener.Addr().String())
	got, err := InterceptionThroughTunnel(context.Background())
	if err != nil || !got.Working || got.Tool != "claude" || len(got.Unread) != 1 || got.Unread[0] != (UnreadTool{Tool: "codex", Host: "chatgpt.com", Reason: UnreadCertificate}) {
		t.Fatalf("%+v, %v", got, err)
	}
	if asked.Load() != 1 {
		t.Fatalf("asked %d times", asked.Load())
	}

	// The control host leads nowhere, as with no tunnel: no answer from Phase.
	throughTunnelTo(t, "")
	if _, err := InterceptionThroughTunnel(context.Background()); !errors.Is(err, ErrNotThroughTunnel) {
		t.Fatalf("with no tunnel: %v", err)
	}
	// Or to something that is not Phase, as a resolver that answers for every name.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>did you mean...</html>"))
	}))
	defer other.Close()
	throughTunnelTo(t, other.Listener.Addr().String())
	if _, err := InterceptionThroughTunnel(context.Background()); !errors.Is(err, ErrNotThroughTunnel) {
		t.Fatalf("answered by something that is not Phase: %v", err)
	}
}
