//go:build unix

package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"syscall"
	"time"
)

// NewChannel makes the connection an engine attaches on: the helper's end, and the
// end it hands to the engine with SendChannel. The helper made it, after it looked at
// who was asking, so nothing was written to it before then and nobody else holds it.
func NewChannel() (helperEnd net.Conn, engineEnd *os.File, err error) {
	// No program started meanwhile gets a copy of either end.
	syscall.ForkLock.RLock()
	descriptors, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(descriptors[0])
		syscall.CloseOnExec(descriptors[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	ours := os.NewFile(uintptr(descriptors[0]), "phase helper channel")
	engineEnd = os.NewFile(uintptr(descriptors[1]), "phase engine channel")
	helperEnd, err = net.FileConn(ours)
	_ = ours.Close()
	if err != nil {
		_ = engineEnd.Close()
		return nil, nil, err
	}
	return helperEnd, engineEnd, nil
}

// SendChannel answers an engine that asked to attach with its end of a channel. The
// caller closes engineEnd once the engine has spoken on the channel: it has its own
// copy by then, and macOS can shut a socket that is closed while still on its way.
func (c *Conn) SendChannel(engineEnd *os.File) error {
	unixConn, ok := c.conn.(interface {
		WriteMsgUnix(b, oob []byte, addr *net.UnixAddr) (n, oobn int, err error)
	})
	if !ok {
		return errors.New("a channel is handed over a Unix socket only")
	}
	line, err := json.Marshal(Reply{Channel: true})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	rights := syscall.UnixRights(int(engineEnd.Fd()))
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	written, rightsWritten, err := unixConn.WriteMsgUnix(line, rights, nil)
	if err != nil {
		return err
	}
	if written != len(line) || rightsWritten != len(rights) {
		return errors.New("the channel was only partly sent")
	}
	return nil
}

// OpenChannel asks the helper to attach, as an engine does, and returns the channel
// the helper answers with. The attach itself is then sent on that channel. A helper
// that won't take this program answers with a Refusal.
func (c *Conn) OpenChannel(wait time.Duration) (*Conn, error) {
	unixConn, ok := c.conn.(interface {
		ReadMsgUnix(b, oob []byte) (n, oobn, flags int, addr *net.UnixAddr, err error)
	})
	if !ok {
		return nil, errors.New("a channel is handed over a Unix socket only")
	}
	if err := c.Send(Request{Op: OpAttach}); err != nil {
		return nil, err
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(wait))
	var (
		line     []byte
		received []int
	)
	discard := func() {
		for _, descriptor := range received {
			_ = syscall.Close(descriptor)
		}
	}
	buffer, rights := make([]byte, 4096), make([]byte, syscall.CmsgSpace(4*8))
	for !bytes.ContainsRune(line, '\n') {
		read, rightsRead, _, _, err := unixConn.ReadMsgUnix(buffer, rights)
		if rightsRead > 0 {
			if messages, parseErr := syscall.ParseSocketControlMessage(rights[:rightsRead]); parseErr == nil {
				for index := range messages {
					if descriptors, rightsErr := syscall.ParseUnixRights(&messages[index]); rightsErr == nil {
						for _, descriptor := range descriptors {
							syscall.CloseOnExec(descriptor)
						}
						received = append(received, descriptors...)
					}
				}
			}
		}
		if err != nil {
			discard()
			return nil, err
		}
		line = append(line, buffer[:read]...)
		if len(line) > MaxMessage {
			discard()
			return nil, ErrTooLong
		}
	}
	var reply Reply
	if err := json.Unmarshal(line[:bytes.IndexByte(line, '\n')], &reply); err != nil {
		discard()
		return nil, err
	}
	switch {
	case reply.Refused:
		discard()
		return nil, &Refusal{Reason: reply.Error}
	case reply.Error != "":
		discard()
		return nil, errors.New(reply.Error)
	case !reply.Channel || len(received) != 1:
		discard()
		return nil, errors.New("the helper answered without a channel")
	}
	file := os.NewFile(uintptr(received[0]), "phase helper channel")
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		return nil, err
	}
	return Wrap(vouching(conn)), nil
}
