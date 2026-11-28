//go:build !linux

package helper

import "net"

// watched changes nothing here: the system is asked who is on the other end of a
// connection, and needs nothing kept of what was read from it.
func watched(conn net.Conn) net.Conn { return conn }
