package tunnel

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/phasehq/cli/internal/tunnel/owner"
)

// A control request a program sends through the tunnel reaches the proxy with word
// that it came that way, and of the AI tool the program runs under. That is what a
// command's question about interception is answered by.
func TestAControlRequestIsNotedAsHavingComeThroughTheTunnel(t *testing.T) {
	proxy, address := startControlProxy(t)
	reader := &fakeReader{}
	router := NewRouter(&Upstream{Servers: []string{"127.0.0.1"}, OnlyOverrides: true}, nil)
	if err := router.Update("http://phase:secret@"+address, "", nil); err != nil {
		t.Fatal(err)
	}
	router.Read(reader, false)
	command := owner.Process{PID: 7001, Executable: "/usr/local/bin/phase", UID: os.Getuid()}
	router.FindOwnersWith(func(context.Context, int, netip.AddrPort) (owner.Process, error) { return command, nil }, time.Second)
	above := map[int]string{7001: "claude"}
	router.above = func(pid int) string { return above[pid] }

	if status, _ := askControl(t, router, 80, "/v1/interception", ControlHost); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	// The same command, started by no tool.
	delete(above, 7001)
	if status, _ := askControl(t, router, 80, "/v1/interception", ControlHost); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	// Phase's own CLI is the program that asks. Its flows to anywhere else are
	// left alone as one of Phase's proxies', and its question is still answered.
	router.RelayPhaseProxies(command.Executable)
	above[7001] = "codex"
	if status, _ := askControl(t, router, 80, "/v1/interception", ControlHost); status != http.StatusOK {
		t.Fatalf("Phase's own CLI was not answered: status %d", status)
	}
	reader.mu.Lock()
	controls := append([]string(nil), reader.controls...)
	reader.mu.Unlock()
	if !reflect.DeepEqual(controls, []string{"claude", "", "codex"}) {
		t.Fatalf("the proxy was told the requests came from %q", controls)
	}
	if len(proxy.requests()) != 3 {
		t.Fatalf("the proxy was asked %d times", len(proxy.requests()))
	}
	// Another user's program is answered nothing.
	command.UID = os.Getuid() + 1
	program, routerEnd := net.Pipe()
	defer program.Close()
	found := answers(t, router.AnswerDNS(query(t, ControlHost+".", dnsmessage.TypeA)))
	controlAddress := netip.AddrFrom4(found[0].Body.(*dnsmessage.AResource).A)
	router.HandleTCP(routerEnd, Flow{Source: netip.AddrPortFrom(LocalAddress, 50101), Dest: netip.AddrPortFrom(controlAddress, 80)})
	if len(proxy.requests()) != 3 {
		t.Fatal("another user's program reached the control API")
	}
}

// A tool pointed at a model service nothing reads is still let through, and the
// proxy is told for as long as the connection lasts. Another program's connection
// to the same service says nothing about any tool.
func TestAToolsConnectionToAnUnreadModelServiceIsReported(t *testing.T) {
	setup := newReadSetup(t)
	setup.owners.process = claudeCode
	program := setup.openHeld(elsewhereHost)
	if seen := setup.arrives(setup.ends.atDestination); seen.authority != "" {
		t.Fatalf("the flow went to the proxy: %+v", seen)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		setup.reader.mu.Lock()
		told, open := append([]string(nil), setup.reader.elsewhere...), setup.reader.elsewhereOpen
		setup.reader.mu.Unlock()
		if reflect.DeepEqual(told, []string{"claude " + elsewhereHost}) && open == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the proxy was told %q, with %d open", told, open)
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = program.Close()
	for {
		setup.reader.mu.Lock()
		open := setup.reader.elsewhereOpen
		setup.reader.mu.Unlock()
		if open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the connection ended and the proxy was never told")
		}
		time.Sleep(5 * time.Millisecond)
	}
	setup.counts(map[string]int{"unread_elsewhere": 1, "tcp": 1})

	// A browser reaching the same service is no tool.
	setup.owners.process = browser
	setup.open(elsewhereHost)
	setup.arrives(setup.ends.atDestination)
	setup.reader.mu.Lock()
	defer setup.reader.mu.Unlock()
	if len(setup.reader.elsewhere) != 1 {
		t.Fatalf("another program's connection was reported: %q", setup.reader.elsewhere)
	}
}
