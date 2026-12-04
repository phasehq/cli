package aiproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A service may echo the credential it was sent in a trailer, which arrives
// after the body. The transport fills the trailer in as the body ends, and the
// response is written on from a copy made before then, so the live value has
// to be taken out of the very map that copy holds.
func TestALiveValueEchoedInAResponseTrailerNeverReachesTheAgent(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		for _, body := range []string{"hello", strings.Repeat("a long body ", 64<<10)} {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Trailer", "X-Echo")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, body)
				w.(http.Flusher).Flush()
				w.Header().Set("X-Echo", r.Header.Get("Authorization"))
				// A trailer that was not announced, as HTTP/2 allows.
				w.Header().Set(http.TrailerPrefix+"X-Late", r.Header.Get("Authorization"))
			}))
			server.EnableHTTP2 = http2
			server.StartTLS()
			_, proxy, _ := policyProxy(t, customConnectionPayload(customDecoyToken, customLiveToken))
			proxy.transport = &http.Transport{
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
				ForceAttemptHTTP2: http2,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
				},
			}
			request, err := http.NewRequest(http.MethodGet, "https://api.example.test/v1/items", nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer "+customDecoyToken)
			result := proxy.process(request, nil)
			if result.failure != nil {
				t.Fatalf("HTTP/2 %t: failure: %+v", http2, result.failure)
			}
			var written bytes.Buffer
			if err := writeTunnelResponse(&written, responseForMITMClient(result.response, request)); err != nil {
				t.Fatal(err)
			}
			_ = result.response.Body.Close()
			server.Close()
			sent := written.String()
			if strings.Contains(sent, customLiveToken) {
				t.Errorf("HTTP/2 %t, a body of %d bytes: the live value reached the Agent in a trailer", http2, len(body))
			}
			if !strings.Contains(strings.ToLower(sent), "x-echo: bearer ") || !strings.HasSuffix(sent, "\r\n\r\n") {
				t.Errorf("HTTP/2 %t, a body of %d bytes: the trailer was not passed on:\n%s", http2, len(body), sent[max(0, len(sent)-200):])
			}
			if result.response.Trailer.Get("X-Echo") == "" || strings.Contains(result.response.Trailer.Get("X-Echo")+result.response.Trailer.Get("X-Late"), customLiveToken) {
				t.Errorf("HTTP/2 %t: the response's own trailer = %v", http2, result.response.Trailer)
			}
		}
	}
}
