//go:build linux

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
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/phasehq/cli/internal/tunnel"
	"github.com/phasehq/cli/internal/tunnel/control"
	"github.com/phasehq/cli/internal/tunnel/group"
)

// The helper's file is the one Install puts in place, or the helper lets nothing
// attach: root's, with the group's bit, changeable by nobody else, of a group that
// isn't root's and has no members.
func TestTheHelpersGroupIsOnlyTakenFromAProtectedFile(t *testing.T) {
	directory := t.TempDir()
	groups, passwd := filepath.Join(directory, "group"), filepath.Join(directory, "passwd")
	restoreGroups, restorePasswd := groupFilePath, passwdFilePath
	groupFilePath, passwdFilePath = groups, passwd
	t.Cleanup(func() { groupFilePath, passwdFilePath = restoreGroups, restorePasswd })
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(groups, "root:x:0:\nphase-tunnel:x:990:\nstaff:x:50:ada,grace\n")
	write(passwd, "root:x:0:0::/root:/bin/sh\nada:x:1000:1000::/home/ada:/bin/sh\nlin:x:1001:991::/home/lin:/bin/sh\n")
	for group, want := range map[int]string{990: "", 50: "ada, grace", 991: "lin", 12345: ""} {
		if got := groupMembers(group); got != want {
			t.Errorf("group %d has the members %q", group, got)
		}
	}
	for name, file := range map[string]fakeFile{
		"not root's":              {uid: 1000, gid: 990, mode: 0o755 | os.ModeSetgid},
		"without the group's bit": {uid: 0, gid: 990, mode: 0o755},
		"changeable by its group": {uid: 0, gid: 990, mode: 0o775 | os.ModeSetgid},
		"of root's own group":     {uid: 0, gid: 0, mode: 0o755 | os.ModeSetgid},
		"of a group with members": {uid: 0, gid: 50, mode: 0o755 | os.ModeSetgid},
	} {
		if group, err := protectedGroup(file); err == nil {
			t.Errorf("a file %s gave the group %d", name, group)
		}
	}
	if group, err := protectedGroup(fakeFile{uid: 0, gid: 990, mode: 0o755 | os.ModeSetgid}); err != nil || group != 990 {
		t.Errorf("the file Install puts in place: %d, %v", group, err)
	}
}

type fakeFile struct {
	uid, gid uint32
	mode     os.FileMode
}

func (f fakeFile) Name() string       { return "phase-tunnel" }
func (f fakeFile) Size() int64        { return 0 }
func (f fakeFile) Mode() os.FileMode  { return f.mode }
func (f fakeFile) ModTime() time.Time { return time.Time{} }
func (f fakeFile) IsDir() bool        { return false }
func (f fakeFile) Sys() any           { return &syscall.Stat_t{Uid: f.uid, Gid: f.gid} }

// What a connection the helper reads says is who wrote everything read from it so
// far: one program, or nobody it will name. Asking takes nothing away, because a
// message that was read along with the one before it has no read of its own to be
// known by. And a second writer is never forgotten.
func TestAWatchedConnectionNamesTheOneWriterOfAllItRead(t *testing.T) {
	ada, grace := unix.Ucred{Pid: 10, Uid: 1000, Gid: 990}, unix.Ucred{Pid: 11, Uid: 1000, Gid: 990}
	conn := &watchedConn{}
	if _, single := conn.writer(); single {
		t.Error("nothing was read, and somebody was named")
	}
	conn.note(ada)
	conn.note(ada)
	for asked := 1; asked <= 3; asked++ {
		if writer, single := conn.writer(); !single || writer != ada {
			t.Errorf("one writer, asked %d times: %+v, %v", asked, writer, single)
		}
	}
	conn.note(grace)
	if _, single := conn.writer(); single {
		t.Error("two writers were taken for one")
	}
	conn.note(ada)
	if _, single := conn.writer(); single {
		t.Error("the second writer was forgotten once the first wrote again")
	}
	// The same process naming another group is not the same thing said twice.
	renamed := &watchedConn{}
	renamed.note(ada)
	renamed.note(unix.Ucred{Pid: ada.Pid, Uid: ada.Uid, Gid: 1000})
	if _, single := renamed.writer(); single {
		t.Error("one process that said two things of itself was taken at its word")
	}
	unnamed := &watchedConn{}
	unnamed.note(ada)
	unnamed.unnamed = true
	if _, single := unnamed.writer(); single {
		t.Error("something read with no credentials was taken for the writer's")
	}
}

// Two messages the engine wrote before the helper read either: what the engine's
// loop does when a change of names and its ping fall due together, and what
// happens whenever the helper is held up for a second. They come out of one read,
// and the second is answered from what was read ahead. Both are the engine's.
//
// Then another program writes on the same connection, and from there on nothing
// read from it is anybody's, whoever writes next.
func TestMessagesReadTogetherHaveTheirWriterAndAnotherWriterEndsIt(t *testing.T) {
	ours, theirs, err := control.NewChannel()
	if err != nil {
		t.Fatal(err)
	}
	ours = watched(ours)
	held, ok := ours.(*watchedConn)
	if !ok {
		t.Fatal("the helper's end isn't watched")
	}
	defer ours.Close()
	engine, err := net.FileConn(theirs)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	update, _ := json.Marshal(control.Request{Op: control.OpUpdate, Domains: []string{"example.test"}})
	ping, _ := json.Marshal(control.Request{Op: control.OpPing})
	// One write, so that one read brings both.
	if _, err := engine.Write(append(append(update, '\n'), append(ping, '\n')...)); err != nil {
		t.Fatal(err)
	}
	channel := control.Wrap(ours)
	for index, want := range []string{control.OpUpdate, control.OpPing} {
		var request control.Request
		if err := channel.Receive(&request, 2*time.Second); err != nil {
			t.Fatalf("message %d: %v", index+1, err)
		}
		writer, single := held.writer()
		if request.Op != want || !single || int(writer.Pid) != os.Getpid() || int(writer.Uid) != os.Getuid() {
			t.Fatalf("message %d (%s): one writer named = %v, as process %d; the writer is process %d", index+1, request.Op, single, writer.Pid, os.Getpid())
		}
	}
	// Another program, on a copy of the engine's end.
	other := exec.Command("/bin/sh", "-c", `printf '{"op":"ping"}\n' >&3`)
	other.ExtraFiles = []*os.File{theirs}
	if err := other.Run(); err != nil {
		t.Fatal(err)
	}
	_ = theirs.Close()
	var request control.Request
	if err := channel.Receive(&request, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if writer, single := held.writer(); single {
		t.Fatalf("another program wrote on the connection, and process %d is still named as its one writer", writer.Pid)
	}
	if _, err := engine.Write(append(ping, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := channel.Receive(&request, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, single := held.writer(); single {
		t.Fatal("the other writer was forgotten once the first wrote again")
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
	peerTestUser     = "PHASE_HELPER_PEER_TEST_USER"
	peerTestGroup    = "PHASE_HELPER_PEER_TEST_GROUP"
)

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

func nextEnvironment() []string {
	return peerTestEnvironment(map[string]string{
		peerTestRole: os.Getenv(peerTestNextRole), peerTestSocket: os.Getenv(peerTestSocket),
		peerTestNext: os.Getenv(peerTestLast), peerTestNextRole: os.Getenv(peerTestLastRole),
	})
}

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

// vouch is what this process says of itself with a message: the group it was given,
// when it kept one, as an engine says it.
func vouch() []byte {
	saved, held := control.SavedGroup()
	if !held {
		return nil
	}
	return unix.UnixCredentials(&unix.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(saved)})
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
		if messages, parseErr := syscall.ParseSocketControlMessage(rights[:max(rightsRead, 0)]); parseErr == nil {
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

func theAttach() *control.Attach {
	_, public, _ := tunnel.NewKeyPair()
	return &control.Attach{EnginePublicKey: public, EnginePort: 40000, Routes: []string{"0.0.0.0/1", "128.0.0.0/1"}}
}

// attachOn sends an attach on a channel, saying of itself what this process may,
// and reads the answer.
func attachOn(channel *os.File) error {
	raw, err := net.FileConn(channel)
	if err != nil {
		return err
	}
	defer raw.Close()
	request, _ := json.Marshal(control.Request{Op: control.OpAttach, Attach: theAttach()})
	if _, _, err := raw.(*net.UnixConn).WriteMsgUnix(append(request, '\n'), vouch(), nil); err != nil {
		return err
	}
	return answerOn(raw)
}

func answerOn(raw net.Conn) error {
	var reply control.Reply
	err := control.Wrap(raw).Receive(&reply, 10*time.Second)
	switch {
	case err == nil && reply.Refused:
		return &control.Refusal{Reason: reply.Error}
	case err == nil && reply.Error != "":
		return errors.New(reply.Error)
	}
	return err
}

// TestHelperPeerProcess is no test. It is what TestOnlyTheHelpersOwnProgramAttaches
// starts this test binary as.
func TestHelperPeerProcess(t *testing.T) {
	role, socket := os.Getenv(peerTestRole), os.Getenv(peerTestSocket)
	if role == "" {
		return
	}
	// The test binary stands in for the helper's copy of Phase, and plays every
	// part. It keeps the group it was given in each part but the helper's, so that
	// the helper is tested against its own program doing what only an engine
	// should, and what an engine never does.
	group.KeepOrDrop(role != "helper")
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
	// ask is what an engine first sends, with what this process may say of itself.
	ask := func(conn *net.UnixConn, credentials []byte) {
		if _, _, err := conn.WriteMsgUnix([]byte(`{"op":"attach"}`+"\n"), credentials, nil); err != nil {
			fmt.Println("error:", err)
			os.Exit(0)
		}
	}
	switch role {
	case "helper":
		// A real helper but for the machine it changes, with the system's own say on
		// who connects. It serves until its input closes.
		uid := 0
		fmt.Sscan(os.Getenv(peerTestUser), &uid)
		system := &fakeSystem{internetUp: true, tunnelWorks: true}
		instance, err := New(Options{
			SocketPath: socket, AllowedUID: uid, System: system,
			Probe: system.probe, EngineAnswers: func(time.Duration) bool { return true },
			Logf: func(format string, arguments ...any) { fmt.Fprintf(os.Stderr, "helper: "+format+"\n", arguments...) },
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
	case "engine-burst", "engine-then-another":
		// An engine that attaches, by hand so that what it writes can be chosen.
		conn := dial()
		ask(conn, vouch())
		channel, err := channelFrom(conn)
		if err != nil {
			fmt.Println(outcome(err))
			break
		}
		raw, err := net.FileConn(channel)
		if err != nil {
			fmt.Println("error:", err)
			break
		}
		attach, _ := json.Marshal(control.Request{Op: control.OpAttach, Attach: theAttach()})
		if _, _, err := raw.(*net.UnixConn).WriteMsgUnix(append(attach, '\n'), vouch(), nil); err != nil {
			fmt.Println("error:", err)
			break
		}
		if err := answerOn(raw); err != nil {
			fmt.Println(outcome(err))
			break
		}
		if role == "engine-burst" {
			// A change of names and a ping in one write, as when both fall due
			// together: the helper reads them in one go, three times over.
			update, _ := json.Marshal(control.Request{Op: control.OpUpdate, Domains: []string{"example.test"}})
			ping, _ := json.Marshal(control.Request{Op: control.OpPing})
			both := append(append(update, '\n'), append(ping, '\n')...)
			for range 3 {
				if _, _, err := raw.(*net.UnixConn).WriteMsgUnix(both, vouch(), nil); err != nil {
					fmt.Println("error:", err)
					os.Exit(0)
				}
				time.Sleep(100 * time.Millisecond)
			}
		} else {
			// Another program writes on the engine's own channel.
			next := exec.Command(os.Getenv(peerTestNext), "-test.run=^TestHelperPeerProcess$")
			next.Env, next.ExtraFiles, next.Stdout, next.Stderr = nextEnvironment(), []*os.File{channel}, os.Stdout, os.Stderr
			if err := next.Run(); err != nil {
				fmt.Println("error:", err)
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
		reply, err := control.Ask(socket, control.Request{Op: control.OpStatus}, 5*time.Second)
		switch {
		case err != nil || reply.Status == nil:
			fmt.Println("error:", err)
		case reply.Status.Attached && reply.Status.EnginePID == os.Getpid():
			fmt.Println("still attached")
		default:
			fmt.Println("let go")
		}
	case "poke":
		// One message on a channel that is somebody else's.
		if _, err := inherited.Write([]byte(`{"op":"ping"}` + "\n")); err != nil {
			fmt.Println("error:", err)
		}
	case "claim":
		// Name a group this process was never given. The kernel doesn't send it.
		named := 0
		fmt.Sscan(os.Getenv(peerTestGroup), &named)
		conn := dial()
		claimed := unix.UnixCredentials(&unix.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(named)})
		if _, _, err := conn.WriteMsgUnix([]byte(`{"op":"attach"}`+"\n"), claimed, nil); err != nil {
			fmt.Println("not sent:", err)
			break
		}
		_, err := channelFrom(conn)
		fmt.Println(outcome(err))
	case "share":
		// Ask, be handed the channel, and give it to another program to attach on.
		conn := dial()
		ask(conn, vouch())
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
		raw, err := net.FileConn(inherited)
		if err != nil {
			fmt.Println("error:", err)
			break
		}
		request, _ := json.Marshal(control.Request{Op: control.OpAttach, Attach: theAttach()})
		if _, _, err := raw.(*net.UnixConn).WriteMsgUnix(append(request, '\n'), vouch(), nil); err != nil {
			fmt.Println("error:", err)
			break
		}
		// The descriptor is kept across the change of program, as number 3.
		_, _, _ = syscall.RawSyscall(syscall.SYS_FCNTL, inherited.Fd(), syscall.F_SETFD, 0)
		next := os.Getenv(peerTestNext)
		fmt.Println("error:", syscall.Exec(next, []string{next, "-test.run=^TestHelperPeerProcess$"}, nextEnvironment()))
	case "read-answer":
		raw, err := net.FileConn(inherited)
		if err != nil {
			fmt.Println("error:", err)
			break
		}
		fmt.Println(outcome(answerOn(raw)))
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
		ask(conn, vouch())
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
	case "trace":
		// Start the next program with this one tracing it from its first step, as a
		// debugger does, and let it run. The kernel gives a traced program no group.
		runtime.LockOSThread()
		next := exec.Command(os.Getenv(peerTestNext), "-test.run=^TestHelperPeerProcess$")
		next.Env, next.Stdout, next.Stderr = nextEnvironment(), os.Stdout, os.Stderr
		next.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
		if err := next.Start(); err != nil {
			fmt.Println("error:", err)
			break
		}
		pid, signal := next.Process.Pid, 0
		for {
			var status syscall.WaitStatus
			if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil || status.Exited() || status.Signaled() {
				break
			}
			signal = 0
			if status.Stopped() && status.StopSignal() != syscall.SIGTRAP {
				signal = int(status.StopSignal())
			}
			if err := syscall.PtraceCont(pid, signal); err != nil {
				break
			}
		}
	case "report":
		// What this process holds as it runs.
		saved, held := control.SavedGroup()
		fmt.Println(saved, held)
	}
	os.Exit(0)
}

// A real helper, running as root from a file protected as Install protects it, with
// the kernel's own say on who connects, and real programs of an unprivileged user
// trying to attach. Only the helper's own program is let in, and only when it does
// the attaching itself.
//
// It needs root, to make the protected file and to start programs as another user,
// so it runs only where it is asked to: in a throwaway container.
func TestOnlyTheHelpersOwnProgramAttaches(t *testing.T) {
	if os.Getenv("PHASE_TUNNEL_LINUX_TEST") == "" {
		t.Skip("set PHASE_TUNNEL_LINUX_TEST=1 in a throwaway container to run this")
	}
	if os.Geteuid() != 0 {
		t.Fatal("this needs root")
	}
	const user, ownGID, otherGID = 1000, 61234, 61235
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp("/opt", "ph")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	copyOf := func(name string, gid int, mode os.FileMode) string {
		t.Helper()
		content, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, content, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, 0, gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// The helper's file: what Install would put in place.
	program := copyOf("helper", ownGID, 0o755|os.ModeSetgid)
	// The same code given another group is another program to the helper.
	another := copyOf("another", otherGID, 0o755|os.ModeSetgid)
	// And the same code given no group at all.
	plain := copyOf("plain", 0, 0o755)

	socket := filepath.Join(directory, "s")
	helper := exec.Command(program, "-test.run=^TestHelperPeerProcess$")
	helper.Env = peerTestEnvironment(map[string]string{peerTestRole: "helper", peerTestSocket: socket, peerTestUser: fmt.Sprint(user)})
	var helperLog bytes.Buffer
	helper.Stderr = &helperLog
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
			t.Fatalf("the helper didn't start: %s", helperLog.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// run starts a program in a role as the unprivileged user, with the programs and
	// roles that follow it, and returns what was said of the attach.
	run := func(binary, role string, following ...string) string {
		t.Helper()
		values := map[string]string{peerTestRole: role, peerTestSocket: socket, peerTestGroup: fmt.Sprint(ownGID)}
		for index, name := range []string{peerTestNext, peerTestNextRole, peerTestLast, peerTestLastRole} {
			if index < len(following) {
				values[name] = following[index]
			}
		}
		command := exec.Command(binary, "-test.run=^TestHelperPeerProcess$")
		command.Env = peerTestEnvironment(values)
		command.Dir = "/"
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: user, Gid: user}}
		output, err := command.Output()
		if err != nil {
			t.Fatalf("%s as %s: %v: %s", filepath.Base(binary), role, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	// The kernel gives the file's group to a program started from it, and to no other.
	if got := run(program, "report"); got != fmt.Sprintf("%d true", ownGID) {
		t.Fatalf("the helper's own program holds %q", got)
	}
	if got := run(plain, "report"); !strings.HasSuffix(got, "false") {
		t.Fatalf("a program with no group of its own holds %q", got)
	}
	if got := run(plain, "trace", program, "report"); !strings.HasSuffix(got, "false") {
		t.Fatalf("the helper's own program, started under a tracer, holds %q", got)
	}
	if got := run(plain, "claim"); !strings.HasPrefix(got, "not sent:") {
		t.Errorf("a program that named a group it doesn't hold: %q", got)
	}
	refused := "refused: " + errNotTheEngine.Error()
	for name, got := range map[string]string{
		"the same code, with no group and not the helper's file":             run(plain, "engine"),
		"the same code, given another group":                                 run(another, "engine"),
		"the helper's own program, started under a tracer":                   run(plain, "trace", program, "engine"),
		"a program the engine's channel was shared with":                     run(program, "share", plain, "speak"),
		"a program of another group the channel was shared with":             run(program, "share", another, "speak"),
		"a second process of the helper's own program, on a shared channel":  run(program, "share", program, "speak"),
		"a program that wrote the attach and then became the helper's own":   run(program, "share", plain, "speak-then-become", program, "read-answer"),
		"a program that queued the request and then became the helper's own": run(plain, "queue-then-become", program, "idle"),
		"one of another group that queued it and then became the helper's":   run(another, "queue-then-become", program, "idle"),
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
		t.Fatalf("the helper's own program: %q\n%s", got, helperLog.String())
	}
	// The engine stays attached when the helper reads two of its messages in one go,
	// and is let go the moment another program writes on its channel.
	if got := run(program, "engine-burst"); got != "still attached" {
		t.Errorf("an engine whose messages were read two at a time: %q\n%s", got, helperLog.String())
	}
	if got := run(program, "engine-then-another", plain, "poke"); got != "let go" {
		t.Errorf("an engine on whose channel another program wrote: %q", got)
	}
	if !strings.Contains(helperLog.String(), "spoke on its channel") {
		t.Errorf("the helper didn't say why it let go:\n%s", helperLog.String())
	}
	// The user's other programs may still ask it to stop.
	if _, err := control.Ask(socket, control.Request{Op: control.OpDown}, 5*time.Second); err != nil {
		t.Fatalf("asked to stop: %v", err)
	}
}
