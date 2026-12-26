//go:build !darwin && !linux

package helper

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/tunnel"
	"github.com/phasehq/cli/internal/tunnel/control"
)

// Where there is no helper yet, nothing tells who is on the other end of its
// socket. A helper started there all the same lets nobody in: not the user it was
// started for, and not for a question either.
func TestWithoutACheckNobodyIsLetIn(t *testing.T) {
	if Supported() {
		t.Fatal("a helper is supported here, and its check is the one that lets nobody in")
	}
	h := startWith(t, &fakeSystem{internetUp: true, tunnelWorks: true}, true, nil, nil)
	_, public, _ := tunnel.NewKeyPair()
	for _, request := range []control.Request{
		{Op: control.OpStatus},
		{Op: control.OpAttach},
		{Op: control.OpAttach, Attach: &control.Attach{EnginePublicKey: public, EnginePort: 40000}},
	} {
		if reply, err := control.Ask(h.socket, request, 5*time.Second); err == nil {
			t.Fatalf("%s was answered: %+v", request.Op, reply)
		}
	}
	if !h.clean() {
		t.Fatal("it changed the machine")
	}
	program, helperEnd := net.Pipe()
	defer program.Close()
	defer helperEnd.Close()
	check := systemPeers{}
	if program, err := check.Engine(helperEnd, os.Getuid()); check.User(helperEnd, os.Getuid()) || program != (Program{}) || !errors.Is(err, ErrUnsupported) {
		t.Fatal("the check that isn't written let someone in")
	}
}
