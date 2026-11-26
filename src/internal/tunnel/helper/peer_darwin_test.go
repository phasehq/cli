//go:build darwin

package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/phasehq/cli/internal/tunnel"
	"github.com/phasehq/cli/internal/tunnel/control"
)

// The engine is the program whose code the kernel measured as the helper's own, and
// that is hardened, as the helper is. Anything less is refused, and a helper that is
// not hardened itself can't tell, so it refuses everything.
func TestEngineRefusalFromWhatTheKernelSays(t *testing.T) {
	const hardened = csValid | csRuntime | 0x300 // as a hardened program runs: hard and kill set too
	helper := signedCode{status: hardened, hash: [cdHashLength]byte{1, 2, 3}}
	other := [cdHashLength]byte{9, 9, 9}
	for name, test := range map[string]struct {
		own, peer signedCode
		want      error
	}{
		"the helper's own program":                        {helper, helper, nil},
		"another program, hardened":                       {helper, signedCode{status: hardened, hash: other}, errNotTheEngine},
		"the same code, not hardened":                     {helper, signedCode{status: csValid, hash: helper.hash}, errNotTheEngine},
		"the same code, changed while it ran":             {helper, signedCode{status: csRuntime, hash: helper.hash}, errNotTheEngine},
		"the same code, open to other programs":           {helper, signedCode{status: hardened | csGetTaskAllow, hash: helper.hash}, errNotTheEngine},
		"the same code, with a debugger attached":         {helper, signedCode{status: hardened | csDebugged, hash: helper.hash}, errNotTheEngine},
		"a program with no signature":                     {helper, signedCode{}, errNotTheEngine},
		"a helper that isn't hardened":                    {signedCode{status: csValid, hash: helper.hash}, signedCode{status: csValid, hash: helper.hash}, errHelperUnprotected},
		"a helper that isn't hardened, and the engine is": {signedCode{status: csValid, hash: helper.hash}, helper, errHelperUnprotected},
	} {
		if got := engineRefusal(test.own, test.peer); !errors.Is(got, test.want) || (test.want == nil) != (got == nil) {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
}

// socketPair is a connection over a Unix socket, as the helper's are: its end, and
// the end of the program that connected.
func socketPair(t *testing.T) (helperEnd, program net.Conn) {
	t.Helper()
	directory, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	listener, err := net.Listen("unix", filepath.Join(directory, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	program, err = net.Dial("unix", filepath.Join(directory, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { program.Close() })
	helperEnd, err = listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { helperEnd.Close() })
	return helperEnd, program
}

// The kernel names the program on the other end of a Unix socket: its user, its
// process, and which of the programs that process has run. Anything that isn't a
// Unix socket has nobody to vouch for it.
func TestTheSystemNamesTheProgramOnTheOtherEnd(t *testing.T) {
	helperEnd, _ := socketPair(t)
	token, err := peerToken(helperEnd)
	if err != nil {
		t.Fatal(err)
	}
	if token.user() != os.Geteuid() || token.program().PID != os.Getpid() || token.program().Run == 0 {
		t.Fatalf("the system says user %d, %+v; this is user %d, process %d", token.user(), token.program(), os.Geteuid(), os.Getpid())
	}
	check := systemPeers{}
	if !check.User(helperEnd, os.Geteuid()) || check.User(helperEnd, os.Geteuid()+1) {
		t.Fatal("the user's own program was not told from another user's")
	}
	// What the kernel says of this process by its token is what it says of it plainly.
	// On Apple silicon every program is signed, if only by the linker. On Intel a
	// program built here has no signature, and the kernel says so both ways.
	plain, plainErr := codeOf(os.Getpid(), nil)
	bound, boundErr := codeOf(token.program().PID, &token)
	switch {
	case plainErr != nil:
		if boundErr == nil || !errors.Is(boundErr, plainErr) {
			t.Fatalf("plainly %v, and by token %+v (%v)", plainErr, bound, boundErr)
		}
	case boundErr != nil || bound != plain || plain.status&csValid == 0:
		t.Fatalf("by token %+v (%v), plainly %+v", bound, boundErr, plain)
	}
	// A token for another run of this process names nobody, signed or not.
	stale := token
	stale[7]++
	if _, err := codeOf(stale.program().PID, &stale); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("the kernel answered for a program this process isn't running: %v", err)
	}

	pipeEnd, other := net.Pipe()
	defer pipeEnd.Close()
	defer other.Close()
	if _, err := check.Engine(pipeEnd, os.Geteuid()); check.User(pipeEnd, os.Geteuid()) || err == nil {
		t.Fatal("a connection with nobody to vouch for it was let in")
	}
}

// The kernel names whoever last used a connection, not whoever opened it. That is why
// one look at the connection a program opened is not enough (serveEngine).
func TestTheSystemNamesWhoeverUsedTheConnectionLast(t *testing.T) {
	ours, theirs, err := control.NewChannel()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	defer theirs.Close()
	named := func() Program {
		t.Helper()
		token, err := peerToken(ours)
		if err != nil {
			t.Fatal(err)
		}
		return token.program()
	}
	// Nobody has used the other end yet: the kernel names whoever made it.
	if program := named(); program.PID != os.Getpid() {
		t.Fatalf("a new channel: %+v", program)
	}
	// Another program writes on it.
	writer := exec.Command("/bin/sh", "-c", "printf x >&3; sleep 5")
	writer.ExtraFiles = []*os.File{theirs}
	if err := writer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = writer.Process.Kill()
		_ = writer.Wait()
	}()
	_ = ours.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := ours.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if program := named(); program.PID == os.Getpid() {
		t.Fatalf("after another program wrote, the kernel still names this one: %+v", program)
	}
	// This one writes: it is named again, though both still hold the end.
	if _, err := theirs.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if _, err := ours.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if program := named(); program.PID != os.Getpid() {
		t.Fatalf("after this program wrote: %+v", program)
	}
}

// The tests' own program is neither hardened nor the helper's copy. A helper that is
// such a program, as one run from a build by hand would be, lets nothing attach:
// it is signed and not hardened, or, on Intel, not signed at all.
func TestAnUnprotectedHelperLetsNothingAttach(t *testing.T) {
	own, ownErr := ownCode()
	if ownErr == nil && own.hardened() {
		t.Skip("the tests were built hardened")
	}
	helperEnd, _ := socketPair(t)
	program, err := (systemPeers{}).Engine(helperEnd, os.Geteuid())
	if program.PID != os.Getpid() {
		t.Fatalf("it looked at process %d", program.PID)
	}
	switch {
	case ownErr != nil:
		if err == nil || !strings.Contains(err.Error(), "can't read its own signature") {
			t.Fatalf("a helper with no signature: %v", err)
		}
	case !errors.Is(err, errHelperUnprotected):
		t.Fatalf("a helper that isn't hardened: %v", err)
	}
}

// What the tests below start this test binary with, to be a helper or one of the
// programs that ask it to attach. Each role may start a next program, and that one a
// last.
const (
	peerTestRole     = "PHASE_HELPER_PEER_TEST_ROLE"
	peerTestSocket   = "PHASE_HELPER_PEER_TEST_SOCKET"
	peerTestNext     = "PHASE_HELPER_PEER_TEST_NEXT"
	peerTestNextRole = "PHASE_HELPER_PEER_TEST_NEXT_ROLE"
	peerTestLast     = "PHASE_HELPER_PEER_TEST_LAST"
	peerTestLastRole = "PHASE_HELPER_PEER_TEST_LAST_ROLE"
)

// peerTestEnvironment is this process's environment with those set, each once.
func peerTestEnvironment(values map[string]string) []string {
	var environment []string
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); !strings.HasPrefix(name, "PHASE_HELPER_PEER_TEST_") {
			environment = append(environment, entry)
		}
	}
	for name, value := range values {
		environment = append(environment, name+"="+value)
	}
	return environment
}

// nextEnvironment is what a role starts its next program with.
func nextEnvironment() []string {
	return peerTestEnvironment(map[string]string{
		peerTestRole: os.Getenv(peerTestNextRole), peerTestSocket: os.Getenv(peerTestSocket),
		peerTestNext: os.Getenv(peerTestLast), peerTestNextRole: os.Getenv(peerTestLastRole),
	})
}

// outcome says what came of asking to attach.
func outcome(err error) string {
	var refusal *control.Refusal
	switch {
	case err == nil:
		return "attached"
	case errors.As(err, &refusal):
		return "refused: " + refusal.Reason
	}
	return "error: " + err.Error()
}

// channelFrom reads the helper's answer to a program that asked to attach, by hand:
// the channel, when one comes with it.
func channelFrom(conn *net.UnixConn) (*os.File, error) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var line []byte
	var channel *os.File
	buffer, rights := make([]byte, 4096), make([]byte, syscall.CmsgSpace(4*8))
	for !bytes.ContainsRune(line, '\n') {
		read, rightsRead, _, _, err := conn.ReadMsgUnix(buffer, rights)
		if messages, parseErr := syscall.ParseSocketControlMessage(rights[:rightsRead]); parseErr == nil {
			for index := range messages {
				if descriptors, rightsErr := syscall.ParseUnixRights(&messages[index]); rightsErr == nil && len(descriptors) == 1 {
					channel = os.NewFile(uintptr(descriptors[0]), "channel")
				}
			}
		}
		if err != nil {
			return nil, err
		}
		line = append(line, buffer[:read]...)
	}
	var reply control.Reply
	if err := json.Unmarshal(line, &reply); err != nil {
		return nil, err
	}
	switch {
	case reply.Refused:
		return nil, &control.Refusal{Reason: reply.Error}
	case reply.Error != "":
		return nil, errors.New(reply.Error)
	case channel == nil:
		return nil, errors.New("no channel came with the answer")
	}
	return channel, nil
}

// attachOn sends an attach on a channel, as an engine does.
func attachOn(channel *os.File) error {
	raw, err := net.FileConn(channel)
	if err != nil {
		return err
	}
	conn := control.Wrap(raw)
	defer conn.Close()
	_, err = conn.Call(control.Request{Op: control.OpAttach, Attach: theAttach()}, 15*time.Second)
	return err
}

func theAttach() *control.Attach {
	_, public, _ := tunnel.NewKeyPair()
	return &control.Attach{EnginePublicKey: public, EnginePort: 40000, Routes: []string{"0.0.0.0/1", "128.0.0.0/1"}}
}

// TestHelperPeerProcess is no test. It is what TestOnlyTheHelpersOwnProgramAttaches
// starts this test binary as.
func TestHelperPeerProcess(t *testing.T) {
	role, socket := os.Getenv(peerTestRole), os.Getenv(peerTestSocket)
	if role == "" {
		return
	}
	// The channel a program was handed by the one that started it.
	inherited := os.NewFile(3, "inherited channel")
	dial := func() *net.UnixConn {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(0)
		}
		return conn.(*net.UnixConn)
	}
	ask := func(conn *net.UnixConn) {
		if _, err := conn.Write([]byte(`{"op":"attach"}` + "\n")); err != nil {
			fmt.Println("error:", err)
			os.Exit(0)
		}
	}
	switch role {
	case "helper":
		// A real helper but for the machine it changes, with the system's own say on
		// who connects. It serves until its input closes.
		system := &fakeSystem{internetUp: true, tunnelWorks: true}
		instance, err := New(Options{
			SocketPath: socket, AllowedUID: os.Getuid(), System: system,
			Probe: system.probe, EngineAnswers: func(time.Duration) bool { return true },
		})
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			cancel()
		}()
		_ = instance.Run(ctx)
	case "engine":
		// What the engine does, with the code the engine uses.
		asking, err := control.Dial(socket)
		if err != nil {
			fmt.Println("error:", err)
			break
		}
		channel, err := asking.OpenChannel(10 * time.Second)
		if err != nil {
			fmt.Println(outcome(err))
			break
		}
		_, err = channel.Call(control.Request{Op: control.OpAttach, Attach: theAttach()}, 15*time.Second)
		fmt.Println(outcome(err))
	case "share":
		// Ask, be handed the channel, and give it to another program to attach on.
		conn := dial()
		ask(conn)
		channel, err := channelFrom(conn)
		if err != nil {
			fmt.Println(outcome(err))
			break
		}
		next := exec.Command(os.Getenv(peerTestNext), "-test.run=^TestHelperPeerProcess$")
		next.Env, next.ExtraFiles, next.Stdout, next.Stderr = nextEnvironment(), []*os.File{channel}, os.Stdout, os.Stderr
		if err := next.Run(); err != nil {
			fmt.Println("error:", err)
		}
	case "speak":
		fmt.Println(outcome(attachOn(inherited)))
	case "speak-then-become":
		// Write the attach, then become another program in the same process, with the
		// channel still open: the program the helper finds there wrote nothing.
		request, _ := json.Marshal(control.Request{Op: control.OpAttach, Attach: theAttach()})
		if _, err := inherited.Write(append(request, '\n')); err != nil {
			fmt.Println("error:", err)
			break
		}
		next := os.Getenv(peerTestNext)
		fmt.Println("error:", syscall.Exec(next, []string{next, "-test.run=^TestHelperPeerProcess$"}, nextEnvironment()))
	case "read-answer":
		raw, err := net.FileConn(inherited)
		if err != nil {
			fmt.Println("error:", err)
			break
		}
		var reply control.Reply
		err = control.Wrap(raw).Receive(&reply, 10*time.Second)
		switch {
		case err == nil && reply.Refused:
			err = &control.Refusal{Reason: reply.Error}
		case err == nil && reply.Error != "":
			err = errors.New(reply.Error)
		}
		fmt.Println(outcome(err))
	case "queue-then-become":
		// Open the connection, leave a copy of it with another program, write the
		// request, and become the next program at once: by the time the helper looks,
		// the process that wrote may be the helper's own program, and whatever the
		// helper answers goes to the program that kept the copy.
		conn := dial()
		copyOf, err := conn.File()
		if err != nil {
			fmt.Println("error:", err)
			break
		}
		self, _ := os.Executable()
		keeper := exec.Command(self, "-test.run=^TestHelperPeerProcess$")
		keeper.Env = peerTestEnvironment(map[string]string{peerTestRole: "keep", peerTestSocket: socket})
		keeper.ExtraFiles, keeper.Stdout, keeper.Stderr = []*os.File{copyOf}, os.Stdout, os.Stderr
		if err := keeper.Start(); err != nil {
			fmt.Println("error:", err)
			break
		}
		ask(conn)
		next := os.Getenv(peerTestNext)
		_ = syscall.Exec(next, []string{next, "-test.run=^TestHelperPeerProcess$"}, nextEnvironment())
	case "keep":
		raw, err := net.FileConn(inherited)
		if err != nil {
			fmt.Println("error:", err)
			break
		}
		channel, err := channelFrom(raw.(*net.UnixConn))
		if err != nil {
			fmt.Println(outcome(err))
			break
		}
		fmt.Println(outcome(attachOn(channel)))
	case "idle":
		// The helper's own program, doing nothing with a connection it was left.
		time.Sleep(time.Second)
	case "report":
		// What the kernel says of this program as it runs.
		own, err := ownCode()
		switch {
		case err != nil:
			fmt.Println("error:", err)
		case own.hardened():
			fmt.Println("hardened")
		default:
			fmt.Println("not hardened")
		}
	}
	os.Exit(0)
}

// A real helper, hardened as Install hardens it, with the kernel's own say on who
// connects, and real programs trying to attach. Only the helper's own program is let
// in, and only when it does the attaching itself.
func TestOnlyTheHelpersOwnProgramAttaches(t *testing.T) {
	if _, err := os.Stat(codesignPath); err != nil {
		t.Skipf("no %s here", codesignPath)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	copyOf := func(name string) string {
		t.Helper()
		content, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, content, 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// The helper's file: what Install would put in place.
	program := copyOf("helper")
	if err := harden(program); err != nil {
		t.Skipf("programs can't be signed here: %v", err)
	}
	// The same code signed under another name is another program to the kernel.
	another := copyOf("another")
	if output, err := exec.Command(codesignPath, "--force", "--sign", "-", "--options", "runtime", "--identifier", "another.program", another).CombinedOutput(); err != nil {
		t.Skipf("programs can't be signed here: %v: %s", err, output)
	}

	socket := filepath.Join(directory, "s")
	helper := exec.Command(program, "-test.run=^TestHelperPeerProcess$")
	helper.Env = peerTestEnvironment(map[string]string{peerTestRole: "helper", peerTestSocket: socket})
	helper.Stderr = os.Stderr
	stop, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop.Close()
		_ = helper.Wait()
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if reply, err := control.Ask(socket, control.Request{Op: control.OpStatus}, time.Second); err == nil && reply.Status != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the helper didn't start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// run starts a program in a role, with the programs and roles that follow it,
	// and returns what was said of the attach.
	run := func(binary, role string, following ...string) string {
		t.Helper()
		values := map[string]string{peerTestRole: role, peerTestSocket: socket}
		for index, name := range []string{peerTestNext, peerTestNextRole, peerTestLast, peerTestLastRole} {
			if index < len(following) {
				values[name] = following[index]
			}
		}
		command := exec.Command(binary, "-test.run=^TestHelperPeerProcess$")
		command.Env = peerTestEnvironment(values)
		output, err := command.Output()
		if err != nil {
			t.Fatalf("%s as %s: %v: %s", filepath.Base(binary), role, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	refused := "refused: " + errNotTheEngine.Error()
	for name, got := range map[string]string{
		"the same code, not hardened and not the helper's file":              run(self, "engine"),
		"another hardened program":                                           run(another, "engine"),
		"a program the engine's channel was shared with":                     run(program, "share", self, "speak"),
		"another hardened program the channel was shared with":               run(program, "share", another, "speak"),
		"a second process of the helper's own program, on a shared channel":  run(program, "share", program, "speak"),
		"a program that wrote the attach and then became the helper's own":   run(program, "share", self, "speak-then-become", program, "read-answer"),
		"a program that queued the request and then became the helper's own": run(self, "queue-then-become", program, "idle"),
		"a hardened program that queued it and then became the helper's own": run(another, "queue-then-become", program, "idle"),
	} {
		if got != refused {
			t.Errorf("%s: %q", name, got)
		}
	}
	reply, err := control.Ask(socket, control.Request{Op: control.OpStatus}, 5*time.Second)
	if err != nil || reply.Status == nil || reply.Status.Attached || reply.Status.Device != "" {
		t.Fatalf("after the refusals: %+v, %v", reply.Status, err)
	}
	if got := run(program, "engine"); got != "attached" {
		t.Fatalf("the helper's own program: %q", got)
	}
	// The user's other programs may still ask it to stop.
	if _, err := control.Ask(socket, control.Request{Op: control.OpDown}, 5*time.Second); err != nil {
		t.Fatalf("asked to stop: %v", err)
	}
}
