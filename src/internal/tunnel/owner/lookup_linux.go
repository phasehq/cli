//go:build linux

package owner

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Lookup finds the program whose TCP socket has localPort as its own port and remote
// as its far end. A port number is reused for other destinations, so the far end is
// part of the question; only a remote that isn't valid is left out of it. It never
// takes longer than Wait or ctx allows. The calling process is never the answer.
//
// The kernel's socket table says which user a socket is, and gives it a number. It
// doesn't say which process holds it, so the user's own processes are looked
// through for one that does. Nothing here needs privileges, and nothing is run. A
// socket of another user's is answered with that user and no program: this user
// can't see into another's processes, and has no need to.
func Lookup(ctx context.Context, localPort int, remote netip.AddrPort) (Process, error) {
	if localPort < 1 || localPort > 65535 {
		return Process{}, fmt.Errorf("port %d is out of range", localPort)
	}
	ctx, cancel := context.WithTimeout(ctx, Wait)
	defer cancel()
	sockets, err := listSockets(localPort, remote)
	if err != nil {
		return Process{}, err
	}
	self, uid := os.Getpid(), os.Getuid()
	var found *Process
	failure := ErrNotFound
	for _, socket := range sockets {
		if socket.uid != uid {
			if found == nil {
				found = &Process{UID: socket.uid}
			}
			continue
		}
		for _, pid := range holders(ctx, socket.inode, uid, self) {
			process, err := processOf(pid, uid)
			if err != nil {
				// It may have gone since it was listed, and then it holds nothing.
				failure = err
				continue
			}
			if found != nil && found.Executable != process.Executable {
				return Process{}, ErrShared
			}
			if found == nil {
				found = &process
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return Process{}, err
	}
	if found == nil {
		return Process{}, failure
	}
	return *found, nil
}

// heldSocket is one socket of the kernel's table: the user it belongs to, and the
// number the kernel shows it by wherever a process holds it open.
type heldSocket struct {
	uid   int
	inode uint64
}

// socketDump lists the TCP sockets of one address family. Tests replace it.
var socketDump = func(family uint8) ([]*netlink.Socket, error) { return netlink.SocketDiagTCP(family) }

// listSockets finds the TCP sockets with localPort at this end and remote at the
// other. A program that speaks IPv4 through an IPv6 socket is listed among the
// IPv6 ones, with its addresses written as IPv6.
func listSockets(localPort int, remote netip.AddrPort) ([]heldSocket, error) {
	var sockets []heldSocket
	var failure error
	answered := false
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		listed, err := socketDump(family)
		if err != nil {
			failure = err
			continue
		}
		answered = true
		for _, socket := range listed {
			if socket == nil || int(socket.ID.SourcePort) != localPort || socket.INode == 0 {
				continue
			}
			if remote.IsValid() {
				far, ok := netip.AddrFromSlice(socket.ID.Destination)
				if !ok || far.Unmap() != remote.Addr().Unmap() || socket.ID.DestinationPort != remote.Port() {
					continue
				}
			}
			sockets = append(sockets, heldSocket{uid: int(socket.UID), inode: uint64(socket.INode)})
		}
	}
	if !answered {
		return nil, fmt.Errorf("the kernel's socket table can't be read: %w", failure)
	}
	return sockets, nil
}

// procPath is where the kernel shows processes. Tests replace it.
var procPath = "/proc"

// holders lists the processes of one user that hold a socket open.
func holders(ctx context.Context, inode uint64, uid, self int) []int {
	entries, err := os.ReadDir(procPath)
	if err != nil {
		return nil
	}
	wanted := "socket:[" + strconv.FormatUint(inode, 10) + "]"
	var pids []int
	for _, entry := range entries {
		if ctx.Err() != nil {
			return pids
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || int(stat.Uid) != uid {
			continue
		}
		directory := procPath + "/" + entry.Name() + "/fd"
		descriptors, err := os.ReadDir(directory)
		if err != nil {
			continue
		}
		for _, descriptor := range descriptors {
			if target, err := os.Readlink(directory + "/" + descriptor.Name()); err == nil && target == wanted {
				pids = append(pids, pid)
				break
			}
		}
	}
	return pids
}

// processOf reads what the kernel says of a process: the file it runs, which the
// process can't change short of starting another program, and the arguments it
// was started with, which it can.
func processOf(pid, uid int) (Process, error) {
	directory := procPath + "/" + strconv.Itoa(pid)
	executable, err := os.Readlink(directory + "/exe")
	if err != nil {
		return Process{}, err
	}
	// The file was replaced or removed while the program ran, as an update does.
	executable = strings.TrimSuffix(executable, " (deleted)")
	process := Process{PID: pid, Executable: executable, UID: uid}
	if content, err := os.ReadFile(directory + "/cmdline"); err == nil {
		for _, argument := range strings.Split(strings.TrimRight(string(content), "\x00"), "\x00") {
			process.Args = append(process.Args, argument)
		}
	}
	return process, nil
}
