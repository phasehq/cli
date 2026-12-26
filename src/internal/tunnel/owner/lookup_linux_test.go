//go:build linux

package owner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The tools are known by the files they really run from on Linux, as seen in real
// installs, and a file of the same name anywhere else is no tool.
func TestToolsAreKnownByTheFilesTheyRunFromOnLinux(t *testing.T) {
	for executable, want := range map[string]string{
		"/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe": "claude",
		"/home/dev/.local/share/claude/versions/2.1.50":                        "claude",
		"/home/dev/bin/claude": "claude",
		"/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/bin/codex": "codex",
		"/usr/local/lib/node_modules/opencode-ai/bin/opencode.exe":                                                                     "opencode",
		"/tmp/claude.exe":   "",
		"/tmp/opencode.exe": "",
		"/usr/bin/curl":     "",
	} {
		if got := Identify(Process{Executable: executable}); got != want {
			t.Errorf("%s is taken for %q", executable, got)
		}
	}
}

// A connection's program is found from the kernel's socket table, by its own port
// and its far end, and then among this user's processes by the socket's number.
func TestLookupFindsTheProcessThatHoldsTheSocket(t *testing.T) {
	uid, self := os.Getuid(), os.Getpid()
	remote := netip.MustParseAddrPort("203.0.113.10:443")
	socket := func(port uint16, far string, farPort uint16, owner, inode uint32) *netlink.Socket {
		return &netlink.Socket{UID: owner, INode: inode, ID: netlink.SocketID{SourcePort: port, DestinationPort: farPort, Destination: net.ParseIP(far)}}
	}
	proc := t.TempDir()
	process := func(pid int, executable string, sockets ...int) {
		t.Helper()
		directory := filepath.Join(proc, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(directory, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(executable, filepath.Join(directory, "exe")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "cmdline"), []byte("tool\x00--flag\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
		for index, inode := range sockets {
			if err := os.Symlink("socket:["+strconv.Itoa(inode)+"]", filepath.Join(directory, "fd", strconv.Itoa(index+3))); err != nil {
				t.Fatal(err)
			}
		}
	}
	process(4001, "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", 700)
	process(4002, "/usr/bin/curl", 701)
	process(4003, "/usr/bin/git", 702)
	process(4004, "/usr/bin/ssh", 702)
	process(4005, "/usr/bin/node (deleted)", 703)
	process(self, "/usr/bin/self", 704)
	restoreDump, restoreProc := socketDump, procPath
	procPath = proc
	t.Cleanup(func() { socketDump, procPath = restoreDump, restoreProc })
	socketDump = func(family uint8) ([]*netlink.Socket, error) {
		if family == unix.AF_INET6 {
			// A program that speaks IPv4 through an IPv6 socket.
			return []*netlink.Socket{socket(50004, "::ffff:203.0.113.10", 443, uint32(uid), 703)}, nil
		}
		return []*netlink.Socket{
			socket(50001, "203.0.113.10", 443, uint32(uid), 700),
			socket(50001, "198.51.100.7", 443, uint32(uid), 701), // the same port, to somewhere else
			socket(50002, "203.0.113.10", 443, uint32(uid)+1, 799),
			socket(50003, "203.0.113.10", 443, uint32(uid), 702),
			socket(50005, "203.0.113.10", 443, uint32(uid), 704),
			socket(50006, "203.0.113.10", 443, uint32(uid), 798),
		}, nil
	}
	found, err := Lookup(context.Background(), 50001, remote)
	if err != nil || found.PID != 4001 || Identify(found) != "claude" || found.UID != uid || len(found.Args) != 2 {
		t.Fatalf("the tool's connection: %+v, %v", found, err)
	}
	if other, err := Lookup(context.Background(), 50002, remote); err != nil || other.UID == uid || other.Executable != "" {
		t.Fatalf("another user's connection: %+v, %v", other, err)
	}
	if _, err := Lookup(context.Background(), 50003, remote); !errors.Is(err, ErrShared) {
		t.Fatalf("a connection two programs hold: %v", err)
	}
	if replaced, err := Lookup(context.Background(), 50004, remote); err != nil || replaced.Executable != "/usr/bin/node" {
		t.Fatalf("a program whose file was replaced while it ran: %+v, %v", replaced, err)
	}
	if _, err := Lookup(context.Background(), 50005, remote); !errors.Is(err, ErrNotFound) {
		t.Fatalf("this process was the answer: %v", err)
	}
	if _, err := Lookup(context.Background(), 50006, remote); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a socket no process of this user's holds: %v", err)
	}
	if _, err := Lookup(context.Background(), 50009, remote); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a port nothing uses: %v", err)
	}
	socketDump = func(uint8) ([]*netlink.Socket, error) { return nil, errors.New("no socket table") }
	if _, err := Lookup(context.Background(), 50001, remote); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("with no socket table to read: %v", err)
	}
}
