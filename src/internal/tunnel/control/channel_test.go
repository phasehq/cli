//go:build unix

package control

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// listen is a helper's socket, and each connection made to it.
func listen(t *testing.T) (path string, accepted chan net.Conn) {
	t.Helper()
	directory, err := os.MkdirTemp("", "pc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	path = filepath.Join(directory, "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	accepted = make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	return path, accepted
}

// An engine asks to attach with nothing else, and is answered with one end of a
// connection the helper made. What the engine then says travels on that, and not on
// the connection it opened.
func TestAnEngineIsHandedAChannel(t *testing.T) {
	path, accepted := listen(t)
	type answer struct {
		first, onChannel Request
		err              error
	}
	answers := make(chan answer, 1)
	go func() {
		var got answer
		raw := <-accepted
		defer raw.Close()
		asking := Wrap(raw)
		if got.err = asking.Receive(&got.first, 5*time.Second); got.err != nil {
			answers <- got
			return
		}
		ours, theirs, err := NewChannel()
		if err != nil {
			got.err = err
			answers <- got
			return
		}
		got.err = asking.SendChannel(theirs)
		_ = theirs.Close()
		channel := Wrap(ours)
		defer channel.Close()
		if got.err == nil {
			got.err = channel.Receive(&got.onChannel, 5*time.Second)
		}
		if got.err == nil {
			got.err = channel.Send(Reply{PeerPublicKey: "the helper's key"})
		}
		answers <- got
	}()

	asking, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer asking.Close()
	channel, err := asking.OpenChannel(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	reply, err := channel.Call(Request{Op: OpAttach, Attach: &Attach{EnginePublicKey: "the engine's key", EnginePort: 40000}}, 5*time.Second)
	if err != nil || reply.PeerPublicKey != "the helper's key" {
		t.Fatalf("on the channel: %+v, %v", reply, err)
	}
	got := <-answers
	if got.err != nil {
		t.Fatal(got.err)
	}
	if got.first.Op != OpAttach || got.first.Attach != nil {
		t.Fatalf("the engine asked with %+v: the attach itself belongs on the channel", got.first)
	}
	if got.onChannel.Op != OpAttach || got.onChannel.Attach == nil || got.onChannel.Attach.EnginePublicKey != "the engine's key" {
		t.Fatalf("on the channel the helper read %+v", got.onChannel)
	}
}

// A helper that won't take the program answers with a refusal, which is told from an
// error that another try might not meet, and hands over nothing.
func TestARefusalHandsOverNoChannel(t *testing.T) {
	for name, test := range map[string]struct {
		reply   Reply
		refusal bool
	}{
		"a refusal":                 {Reply{Error: "not the engine", Refused: true}, true},
		"an error":                  {Reply{Error: "no channel could be made"}, false},
		"an answer with no channel": {Reply{}, false},
		"a channel that never came": {Reply{Channel: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			path, accepted := listen(t)
			go func() {
				raw := <-accepted
				defer raw.Close()
				asking := Wrap(raw)
				var request Request
				if asking.Receive(&request, 5*time.Second) == nil {
					_ = asking.Send(test.reply)
				}
			}()
			asking, err := Dial(path)
			if err != nil {
				t.Fatal(err)
			}
			defer asking.Close()
			channel, err := asking.OpenChannel(5 * time.Second)
			if err == nil {
				channel.Close()
				t.Fatal("a channel came of it")
			}
			var refusal *Refusal
			if errors.As(err, &refusal) != test.refusal {
				t.Fatalf("got %v", err)
			}
			if test.refusal && refusal.Reason != "not the engine" {
				t.Fatalf("the refusal says %q", refusal.Reason)
			}
		})
	}
}

// Both ends of a new channel are closed when another program is started: neither the
// helper's tools nor the engine's get a copy.
func TestAChannelIsNotLeftToOtherPrograms(t *testing.T) {
	ours, theirs, err := NewChannel()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	defer theirs.Close()
	closedOnExec := func(descriptor uintptr) bool {
		flags, err := fcntl(descriptor)
		return err == nil && flags&1 != 0 // FD_CLOEXEC
	}
	if !closedOnExec(theirs.Fd()) {
		t.Fatal("the engine's end would be left to a program the helper starts")
	}
	raw, err := ours.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var kept bool
	_ = raw.Control(func(descriptor uintptr) { kept = closedOnExec(descriptor) })
	if !kept {
		t.Fatal("the helper's end would be left to a program the helper starts")
	}
}
