//go:build !linux

package control

import "net"

// vouching changes nothing here: the helper asks the system who is on the other
// end of a connection, and needs nothing said by the program itself.
func vouching(conn net.Conn) net.Conn { return conn }
