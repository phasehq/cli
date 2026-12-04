//go:build !darwin && !linux

package helper

import "net"

// systemPeers lets nobody in. There is no helper on this system yet, and nothing
// here that tells who is on the other end of its socket. A helper that ran on a
// check that passes everyone would hand the machine's traffic to any program, so
// the check that isn't written refuses.
type systemPeers struct{}

func (systemPeers) User(net.Conn, int) bool { return false }

func (systemPeers) Engine(net.Conn, int) (Program, error) { return Program{}, ErrUnsupported }
