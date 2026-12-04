//go:build darwin

package helper

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The kernel's code-signing calls have no wrapper in the standard library or in
// x/sys, so they are made by number. The numbers are the same on Intel and Apple
// silicon, and the standard library names both only on the second.
const (
	sysCsops           = 169
	sysCsopsAudittoken = 170

	csOpsStatus = 0 // the code-signing status of a process
	csOpsCDHash = 5 // the hash of the signed code a process runs

	csValid        = 0x00000001 // the code still matches its signature
	csGetTaskAllow = 0x00000004 // other programs of the user's may take control of it
	csRuntime      = 0x00010000 // hardened: nothing is loaded into it, nothing attaches to it
	csDebugged     = 0x10000000 // a debugger has been attached to it

	cdHashLength = 20
)

// auditToken is the kernel's name for one run of one program: its user, its process,
// and a count that changes whenever the process starts another program. Asked of a
// socket, the kernel gives the token of the program that last sent or received on
// the other end, as that process is now. It is not the program that opened the
// socket: a socket can be shared, and a process can start another program after it
// wrote. So one look at it says little, and the helper compares two (serveEngine).
type auditToken [8]uint32

func (t auditToken) user() int { return int(t[1]) }

func (t auditToken) program() Program { return Program{PID: int(t[5]), Run: int(t[7])} }

func peerToken(conn net.Conn) (auditToken, error) {
	var token auditToken
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return token, errors.New("not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return token, err
	}
	var failure error
	err = raw.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(token))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, unix.SOL_LOCAL, unix.LOCAL_PEERTOKEN,
			uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(&size)), 0)
		switch {
		case errno != 0:
			failure = errno
		case size != uint32(unsafe.Sizeof(token)):
			failure = fmt.Errorf("the system named the program in %d bytes", size)
		}
	})
	if err != nil {
		return token, err
	}
	return token, failure
}

// signedCode is what the kernel says of the code a process runs.
type signedCode struct {
	status uint32
	hash   [cdHashLength]byte
}

// hardened reports code that is what it was signed as, with nothing loaded into it
// and nothing in control of it: the kernel refuses a library that isn't the system's
// own, ignores the loader's environment, and lets no debugger attach.
func (c signedCode) hardened() bool {
	return c.status&csValid != 0 && c.status&csRuntime != 0 && c.status&(csGetTaskAllow|csDebugged) == 0
}

// codeOf asks the kernel about a process. With a token it answers only for the
// program the token names, and fails once the process runs another.
func codeOf(pid int, token *auditToken) (signedCode, error) {
	var code signedCode
	if err := csops(pid, csOpsStatus, unsafe.Pointer(&code.status), unsafe.Sizeof(code.status), token); err != nil {
		return code, err
	}
	if err := csops(pid, csOpsCDHash, unsafe.Pointer(&code.hash), cdHashLength, token); err != nil {
		return code, err
	}
	return code, nil
}

func csops(pid, operation int, out unsafe.Pointer, size uintptr, token *auditToken) error {
	var errno syscall.Errno
	if token == nil {
		_, _, errno = syscall.Syscall6(sysCsops, uintptr(pid), uintptr(operation), uintptr(out), size, 0, 0)
	} else {
		_, _, errno = syscall.Syscall6(sysCsopsAudittoken, uintptr(pid), uintptr(operation), uintptr(out), size, uintptr(unsafe.Pointer(token)), 0)
	}
	if errno != 0 {
		return errno
	}
	return nil
}

// ownCode is the helper's own code, read once: it doesn't change while it runs.
var ownCode = sync.OnceValues(func() (signedCode, error) { return codeOf(os.Getpid(), nil) })

// systemPeers asks the kernel who is on the other end of a connection.
type systemPeers struct{}

// User checks who is on the other end of the socket, as well as the socket's own
// permissions.
func (systemPeers) User(conn net.Conn, uid int) bool {
	token, err := peerToken(conn)
	return err == nil && (token.user() == uid || token.user() == 0)
}

// Engine lets in one program: the one this helper is a copy of, run by the user the
// helper serves. The helper and the engine are the same file, which only root can
// change, and phase up starts the engine from it.
//
// The program is the one the kernel measured: its code hash is the helper's own, and
// it is hardened, as the helper is, so nothing else runs inside it. The kernel is
// asked about it by its token, so the answer is about that run of that program and
// fails once the process runs another.
func (systemPeers) Engine(conn net.Conn, uid int) (Program, error) {
	token, err := peerToken(conn)
	if err != nil {
		// Nobody to name: the program that last used the socket has gone.
		return Program{}, errNotTheEngine
	}
	program := token.program()
	own, err := ownCode()
	if err != nil {
		return program, fmt.Errorf("the Phase helper can't read its own signature (%v), so it can't tell its engine from another program", err)
	}
	if token.user() != uid {
		return program, errNotTheEngine
	}
	peer, err := codeOf(program.PID, &token)
	if err != nil {
		// No signature, or the process has gone on to run another program.
		return program, errNotTheEngine
	}
	return program, engineRefusal(own, peer)
}

// engineRefusal says why a program is not this helper's engine, from what the kernel
// says of the two, or nil when it is.
func engineRefusal(own, peer signedCode) error {
	if !own.hardened() {
		return errHelperUnprotected
	}
	if peer.hash != own.hash || !peer.hardened() {
		return errNotTheEngine
	}
	return nil
}
