//go:build linux

package control

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// On Linux the helper knows its engine by a group. The copy of Phase the helper
// was installed with belongs to a group nobody is a member of, and takes that
// group when it starts. The engine keeps it as its saved group and nothing more,
// and says so with every message it sends the helper: the kernel passes
// credentials along with a message, and lets a process name only a group it
// holds. No other program of the user's can say the same.

// SavedGroup is the group this process holds as its saved group alone, apart from
// the group it runs as. Only a process started from the helper's copy has one.
func SavedGroup() (group int, held bool) {
	real, effective, saved := unix.Getresgid()
	return saved, saved != real && effective == real
}

// vouching returns a connection to the helper that sends this process's
// credentials, saved group included, with everything written to it. A process
// with no saved group of its own gets the connection back as it is, and the
// helper sees what the kernel says of it unasked.
func vouching(conn net.Conn) net.Conn {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return conn
	}
	group, held := SavedGroup()
	if !held {
		return conn
	}
	credentials := unix.UnixCredentials(&unix.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Getuid()), Gid: uint32(group)})
	return &vouchedConn{UnixConn: unixConn, credentials: credentials}
}

type vouchedConn struct {
	*net.UnixConn
	credentials []byte
}

func (c *vouchedConn) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n, _, err := c.UnixConn.WriteMsgUnix(p[written:], c.credentials, nil)
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}
