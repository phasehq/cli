//go:build !unix

package control

import (
	"errors"
	"net"
	"os"
	"time"
)

// errNoChannel means this system's sockets can't carry a channel from the helper to
// an engine. There is no helper here.
var errNoChannel = errors.New("a helper can't hand an engine a channel on this system")

// NewChannel is not available here.
func NewChannel() (helperEnd net.Conn, engineEnd *os.File, err error) {
	return nil, nil, errNoChannel
}

// SendChannel is not available here.
func (c *Conn) SendChannel(*os.File) error { return errNoChannel }

// OpenChannel is not available here.
func (c *Conn) OpenChannel(time.Duration) (*Conn, error) { return nil, errNoChannel }
