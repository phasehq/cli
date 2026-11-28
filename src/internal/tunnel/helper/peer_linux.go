//go:build linux

package helper

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Linux has no code signature for the helper to compare, as it compares one on a
// Mac. What it has is a group.
//
// The helper's copy of Phase is root's, and belongs to a group that has no
// members, with the set-group-ID bit. The kernel gives a process started from
// that file the group, and only when the start is a clean one: not while another
// program traces it, not after "no new privileges", not inside a user namespace
// of the user's own making. Every run of the copy gives the group up at once
// (keepOrDropGroup), except the engine, which keeps it as its saved group and
// nothing more.
//
// The engine then says so with each message it sends: the kernel passes a
// sender's credentials along with a message, and lets a process name only a
// group it holds. That is what the helper checks. No other program of the user's
// can name the group, and while the engine holds it the kernel lets none of them
// trace the engine or read its memory, because their groups aren't the engine's.

// engineInvocation reports whether this process was started as the engine. Tests
// replace it, from a file whose name sorts before this one, so before init runs.
var engineInvocation = func(arguments []string) bool {
	return len(arguments) >= 3 && arguments[1] == "tunnel" && arguments[2] == "engine"
}

func init() { keepOrDropGroup() }

// keepOrDropGroup runs before anything else of Phase's does. A process that was
// given a group by the file it started from gives it up, real, effective and
// saved, unless it is the engine and not root: the engine keeps it as its saved
// group. Either way the process can no longer be traced or have its memory read
// by the user's other programs, nor leave a core file behind.
func keepOrDropGroup() {
	real, effective, saved := unix.Getresgid()
	if effective == real && saved == real {
		return
	}
	given := effective
	if given == real {
		given = saved
	}
	keep := real
	if engineInvocation(os.Args) && os.Getuid() != 0 {
		keep = given
	}
	// Every thread, which is what the standard library's call sees to.
	if err := syscall.Setresgid(real, real, keep); err != nil {
		// A process that can't give the group up must not go on holding it.
		fmt.Fprintln(os.Stderr, "phase: couldn't give up the group this program was started with:", err)
		os.Exit(1)
	}
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

// watchedConn is a connection the helper reads, which remembers whose credentials
// came with what it read. The kernel never joins what two programs wrote into one
// read, and attaches to each read the credentials of the program that wrote it:
// its process and user, and the group it named, checked by the kernel, or the
// group it runs as when it named none.
type watchedConn struct {
	*net.UnixConn
	mu      sync.Mutex
	senders []unix.Ucred
	// unnamed says something was read that came with no credentials at all.
	unnamed bool
}

// watched makes the helper's end of a connection one that knows who wrote to it.
// It is called before anything is read from the connection.
func watched(conn net.Conn) net.Conn {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return conn
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return conn
	}
	var failure error
	if err := raw.Control(func(fd uintptr) {
		failure = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
	}); err != nil || failure != nil {
		// Without credentials nothing is taken for the engine: see Engine.
		return conn
	}
	return &watchedConn{UnixConn: unixConn}
}

func (c *watchedConn) Read(p []byte) (int, error) {
	control := make([]byte, unix.CmsgSpace(unix.SizeofUcred)+unix.CmsgSpace(8*4))
	n, controlRead, _, _, err := c.UnixConn.ReadMsgUnix(p, control)
	// A read that failed says so with its error, and has read nothing.
	n = max(n, 0)
	named := false
	if controlRead > 0 {
		if messages, parseErr := unix.ParseSocketControlMessage(control[:controlRead]); parseErr == nil {
			for index := range messages {
				if credentials, credErr := unix.ParseUnixCredentials(&messages[index]); credErr == nil {
					named = true
					c.note(*credentials)
					continue
				}
				// Nothing the helper reads comes with files. Any that do are closed.
				if descriptors, rightsErr := unix.ParseUnixRights(&messages[index]); rightsErr == nil {
					for _, descriptor := range descriptors {
						_ = unix.Close(descriptor)
					}
				}
			}
		}
	}
	if n > 0 && !named {
		c.mu.Lock()
		c.unnamed = true
		c.mu.Unlock()
	}
	return n, err
}

func (c *watchedConn) note(credentials unix.Ucred) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, seen := range c.senders {
		if seen == credentials {
			return
		}
	}
	c.senders = append(c.senders, credentials)
}

// lastSender is whoever wrote everything read since it was last asked, when that
// was one program saying one thing of itself. It forgets what it was told.
func (c *watchedConn) lastSender() (unix.Ucred, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	senders, unnamed := c.senders, c.unnamed
	c.senders, c.unnamed = nil, false
	if unnamed || len(senders) != 1 {
		return unix.Ucred{}, false
	}
	return senders[0], true
}

// ownGroup is the group of the file this helper runs from, when that file is what
// Install puts in place: root's, with the set-group-ID bit, changeable by nobody
// else, and of a group that is neither root's nor one a user belongs to. It is
// read once: the file doesn't change while the helper runs from it.
var ownGroup = sync.OnceValues(func() (int, error) {
	info, err := os.Stat("/proc/self/exe")
	if err != nil {
		return 0, err
	}
	return protectedGroup(info)
})

func protectedGroup(info os.FileInfo) (int, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return 0, errors.New("can't tell who owns the helper's file")
	case stat.Uid != 0:
		return 0, errors.New("the helper's file isn't root's")
	case info.Mode()&os.ModeSetgid == 0:
		return 0, errors.New("the helper's file doesn't give its group to the programs started from it")
	case info.Mode().Perm()&0o022 != 0:
		return 0, errors.New("the helper's file can be changed by others than root")
	case stat.Gid == 0:
		return 0, errors.New("the helper's file belongs to root's own group")
	}
	if members := groupMembers(int(stat.Gid)); members != "" {
		return 0, fmt.Errorf("the helper's group has members (%s), and any of them could pass for the engine", members)
	}
	return int(stat.Gid), nil
}

// groupFilePath and passwdFilePath are where the machine's groups and users are
// listed. Tests replace them.
var (
	groupFilePath  = "/etc/group"
	passwdFilePath = "/etc/passwd"
)

// groupMembers names the users who belong to a group, by either file: listed as
// its members, or having it as the group they log in with. A group in neither
// file has none.
func groupMembers(group int) string {
	var members []string
	wanted := strconv.Itoa(group)
	if content, err := os.ReadFile(groupFilePath); err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) >= 4 && fields[2] == wanted {
				for _, member := range strings.Split(fields[3], ",") {
					if member = strings.TrimSpace(member); member != "" {
						members = append(members, member)
					}
				}
			}
		}
	}
	if content, err := os.ReadFile(passwdFilePath); err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) >= 4 && fields[3] == wanted {
				members = append(members, fields[0])
			}
		}
	}
	return strings.Join(members, ", ")
}

// systemPeers asks the kernel who is on the other end of a connection.
type systemPeers struct{}

// User checks who opened the connection, as well as the socket's own permissions.
func (systemPeers) User(conn net.Conn, uid int) bool {
	opener, err := openerOf(conn)
	return err == nil && (int(opener.Uid) == uid || opener.Uid == 0)
}

// openerOf is the program that opened a connection to the helper's socket, as it
// was at that moment.
func openerOf(conn net.Conn) (*unix.Ucred, error) {
	var unixConn *net.UnixConn
	switch held := conn.(type) {
	case *watchedConn:
		unixConn = held.UnixConn
	case *net.UnixConn:
		unixConn = held
	default:
		return nil, errors.New("not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var opener *unix.Ucred
	var failure error
	if err := raw.Control(func(fd uintptr) {
		opener, failure = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return opener, failure
}

// Engine lets in one program: a process of the user the helper serves that names
// the helper's own group with what it wrote, which the kernel lets only a process
// started from the helper's file do, and only its engine keeps the group to do it
// with. The program it names is the one that wrote what was last read from the
// connection, and it is an error when that was more than one program, or none
// that the kernel named.
func (systemPeers) Engine(conn net.Conn, uid int) (Program, error) {
	held, ok := conn.(*watchedConn)
	if !ok {
		return Program{}, errNotTheEngine
	}
	sender, single := held.lastSender()
	if !single {
		return Program{}, errNotTheEngine
	}
	program := Program{PID: int(sender.Pid)}
	group, err := ownGroup()
	if err != nil {
		return program, fmt.Errorf("%w: %v", errHelperUnprotected, err)
	}
	started, err := processStart(program.PID)
	if err != nil {
		// It has gone, and nothing is taken from a program that isn't there.
		return program, errNotTheEngine
	}
	program.Run = started
	if int(sender.Uid) != uid || int(sender.Gid) != group {
		return program, errNotTheEngine
	}
	if !runsHelperFile(program.PID) {
		return program, errNotTheEngine
	}
	return program, nil
}

// processStart is when a process started, in the kernel's own count. With its
// number it names one process: the number alone is given to another once a
// process has gone.
func processStart(pid int) (int, error) {
	content, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	// The second field is the program's name, in brackets, and may hold anything.
	end := strings.LastIndexByte(string(content), ')')
	if end < 0 {
		return 0, errors.New("the process's state is malformed")
	}
	fields := strings.Fields(string(content[end+1:]))
	// The start time is the 22nd field, and these begin at the third.
	if len(fields) < 20 {
		return 0, errors.New("the process's state is malformed")
	}
	started, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, err
	}
	// It only has to tell two processes apart, and has to fit where int is small.
	return int(started % (1<<31 - 1)), nil
}

// runsHelperFile reports whether a process runs the very file the helper runs
// from, where the helper is allowed to see: a service root starts is, and a
// helper in a container often isn't. Not being allowed to look isn't a refusal,
// because the group has said so already: only the helper's file gives it.
func runsHelperFile(pid int) bool {
	theirs, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return errors.Is(err, os.ErrPermission)
	}
	own, err := os.Stat("/proc/self/exe")
	return err == nil && os.SameFile(own, theirs)
}
