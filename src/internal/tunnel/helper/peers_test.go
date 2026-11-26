package helper

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/tunnel"
	"github.com/phasehq/cli/internal/tunnel/control"
)

// Whoever attaches is sent this machine's traffic, so a program that is not the
// helper's engine gets a refusal and nothing else: nothing it sent is looked at, no
// channel is made for it, and nothing on the machine changes. Asking what the helper
// is doing, and asking it to stop, stay open to the user's other programs: the CLI
// is one of them.
func TestOnlyTheEngineMayAttach(t *testing.T) {
	system := &fakeSystem{internetUp: true, tunnelWorks: true}
	h := startWith(t, system, true, notTheEngine(4242, errNotTheEngine), nil)
	_, public, _ := tunnel.NewKeyPair()
	for name, attach := range map[string]*control.Attach{
		"an attach that is well formed": {EnginePublicKey: public, EnginePort: 40000, Routes: []string{"0.0.0.0/1", "128.0.0.0/1"}},
		"an attach that is malformed":   {EnginePublicKey: "nope", EnginePort: 80, Routes: []string{"everything"}},
		"an attach with no details":     nil,
	} {
		// On the connection it opened, as a helper of an earlier protocol took it.
		_, err := control.Ask(h.socket, control.Request{Op: control.OpAttach, Attach: attach}, 5*time.Second)
		var refusal *control.Refusal
		if !errors.As(err, &refusal) {
			t.Fatalf("%s: a program that isn't the engine got %v", name, err)
		}
		// One answer whatever was sent: the program learns nothing of what the
		// helper would have made of it.
		if refusal.Reason != errNotTheEngine.Error() || !strings.Contains(refusal.Reason, "only the engine") {
			t.Fatalf("%s: the refusal says %q", name, refusal.Reason)
		}
	}
	if runtime.GOOS != "windows" {
		// And asking as an engine does: no channel comes back.
		if conn, err := h.open(); err == nil {
			conn.Close()
			t.Fatal("a program that isn't the engine was handed a channel")
		} else if refusal := (*control.Refusal)(nil); !errors.As(err, &refusal) {
			t.Fatalf("asking for a channel: %v", err)
		}
	}
	if status := h.status(); status.Attached || status.Capturing || status.Device != "" || status.EnginePID != 0 {
		t.Fatalf("after the refusals: %+v", status)
	}
	system.mu.Lock()
	touched := append([]string(nil), system.log...)
	system.mu.Unlock()
	if len(touched) != 0 || !h.clean() {
		t.Fatalf("a refused attach changed the machine: %v", touched)
	}
	if _, err := control.Ask(h.socket, control.Request{Op: control.OpDown}, 5*time.Second); err != nil {
		t.Fatalf("the user's own program couldn't ask the helper to stop: %v", err)
	}
}

// The attach is only taken from the connection the helper made, never from the one
// the program opened: details sent with the first request are not looked at, and an
// engine that sends none on its channel has attached to nothing.
func TestTheAttachIsReadFromTheHelpersOwnChannel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no engine attaches here")
	}
	system := &fakeSystem{internetUp: true, tunnelWorks: true}
	h := start(t, system, true)
	_, public, _ := tunnel.NewKeyPair()
	asking, err := control.Dial(h.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer asking.Close()
	// What a helper of the earlier protocol attached on.
	if err := asking.Send(control.Request{Op: control.OpAttach, Attach: &control.Attach{EnginePublicKey: public, EnginePort: 40000}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if status := h.status(); status.Attached || status.Device != "" {
		t.Fatalf("the helper attached on the connection the program opened: %+v", status)
	}
}

// The helper looks at who asks before it makes the channel, and takes the attach
// only from that same program. Another program that speaks on the channel is turned
// away, whatever it is: one the engine's channel was shared with, or one that wrote
// the attach and has become the real engine since.
func TestTheProgramThatAttachesIsTheOneThatAsked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no engine attaches here")
	}
	asked := Program{PID: 100, Run: 7}
	for name, test := range map[string]struct {
		speaker Program
		reason  error
		refused bool
	}{
		"the engine that asked":                        {asked, nil, false},
		"another process, though it is the engine too": {Program{PID: 101, Run: 7}, nil, true},
		"the same process, running another program":    {Program{PID: 100, Run: 8}, nil, true},
		"a program that is not the engine":             {Program{PID: 102, Run: 1}, errNotTheEngine, true},
	} {
		t.Run(name, func(t *testing.T) {
			system := &fakeSystem{internetUp: true, tunnelWorks: true}
			peers := byConnection(asked, test.speaker, test.reason)
			h := startWith(t, system, true, peers, nil)
			_, public, _ := tunnel.NewKeyPair()
			conn, _, err := h.tryAttach(&control.Attach{EnginePublicKey: public, EnginePort: 40000})
			var refusal *control.Refusal
			if test.refused {
				if !errors.As(err, &refusal) || refusal.Reason != errNotTheEngine.Error() {
					t.Fatalf("got %v", err)
				}
				if status := h.status(); status.Attached || status.Device != "" || !h.clean() {
					t.Fatalf("after the refusal: %+v", status)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if status := h.status(); !status.Attached || status.EnginePID != asked.PID {
				t.Fatalf("attached: %+v", status)
			}
		})
	}
}

// byConnection says one thing of the connection a program opened, which is the first
// the helper asks about, and another of the channel the helper made for it.
func byConnection(opened, channel Program, channelReason error) testPeers {
	var (
		mu    sync.Mutex
		first net.Conn
	)
	return testPeers{user: true, engine: func(conn net.Conn) (Program, error) {
		mu.Lock()
		defer mu.Unlock()
		if first == nil {
			first = conn
		}
		if conn == first {
			return opened, nil
		}
		return channel, channelReason
	}}
}

// The engine is looked at each time it speaks, for as long as it is attached. When
// another program speaks on its channel the helper lets go and steps aside.
func TestAnotherProgramOnTheEnginesChannelEndsTheAttachment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no engine attaches here")
	}
	system := &fakeSystem{internetUp: true, tunnelWorks: true}
	engine := Program{PID: 100, Run: 7}
	var intruder atomic.Bool
	peers := testPeers{user: true, engine: func(net.Conn) (Program, error) {
		if intruder.Load() {
			return Program{PID: 666, Run: 1}, errNotTheEngine
		}
		return engine, nil
	}}
	h := startWith(t, system, true, peers, nil)
	stop := h.attach(nil)
	defer stop()
	h.waitFor("capture", h.captured)
	intruder.Store(true)
	h.waitFor("letting go of the engine", func() bool { return !h.status().Attached && h.clean() })
}

// A helper that can't vouch for itself lets nothing attach, and says so.
func TestAHelperThatIsNotProtectedLetsNothingAttach(t *testing.T) {
	h := startWith(t, &fakeSystem{internetUp: true, tunnelWorks: true}, true, notTheEngine(4242, errHelperUnprotected), nil)
	_, err := control.Ask(h.socket, control.Request{Op: control.OpAttach}, 5*time.Second)
	var refusal *control.Refusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Reason, "isn't protected") {
		t.Fatalf("got %v", err)
	}
	if status := h.status(); status.Attached {
		t.Fatalf("it attached: %+v", status)
	}
}

// A program of another user's is not answered at all, whatever it asks.
func TestAnotherUsersProgramIsNotAnswered(t *testing.T) {
	system := &fakeSystem{internetUp: true, tunnelWorks: true}
	h := startWith(t, system, true, testPeers{user: false}, nil)
	for _, request := range []control.Request{{Op: control.OpStatus}, {Op: control.OpDown}, {Op: control.OpAttach}} {
		reply, err := control.Ask(h.socket, request, 5*time.Second)
		if err == nil {
			t.Fatalf("%s was answered: %+v", request.Op, reply)
		}
		var refusal *control.Refusal
		if errors.As(err, &refusal) {
			t.Fatalf("%s got a reply, where the connection is only closed: %v", request.Op, err)
		}
	}
	if !h.clean() {
		t.Fatal("it changed the machine")
	}
}

// A program that keeps asking to attach fills no log: one line, then none for a
// while, however often it asks.
func TestRefusedAttachesDoNotFillTheLog(t *testing.T) {
	var (
		mu    sync.Mutex
		lines []string
	)
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	h := startWith(t, &fakeSystem{}, true, notTheEngine(4242, errNotTheEngine), logf)
	for range 20 {
		_, _ = control.Ask(h.socket, control.Request{Op: control.OpAttach}, 5*time.Second)
	}
	mu.Lock()
	defer mu.Unlock()
	refused := 0
	for _, line := range lines {
		if strings.Contains(line, "refused an attach") {
			refused++
			if !strings.Contains(line, "process 4242") {
				t.Fatalf("the line doesn't say which process: %q", line)
			}
		}
	}
	if refused != 1 {
		t.Fatalf("20 refused attaches wrote %d lines: %q", refused, lines)
	}
}
