// Package control is how the CLI and the engine talk to the privileged helper: one
// JSON message per line over a Unix socket that only the installing user can open.
//
// The CLI asks what the helper is doing, and asks it to stop, on a connection of its
// own. An engine attaches in two steps, because whoever attaches is sent this
// machine's traffic and the helper has to know it is talking to its own engine. A
// socket that a program opened can be shared with other programs, and written to
// before the program that opened it starts another, so what arrives on it can't be
// pinned to one program. So the engine first asks to attach, with nothing else; the
// helper, once it has seen who asks, makes a connection of its own and hands the
// engine one end; and the attach itself travels on that channel, which did not exist
// until the helper had looked.
package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// ProtocolVersion changes when the helper and the CLI stop understanding each other,
// or when an older helper must no longer be used. A helper of another protocol is
// never used: phase up installs this one in its place.
//
// 2: the helper lets only the engine it was installed with attach, and the engine
// runs from the helper's own copy of the program. A helper of protocol 1 let any
// program of the user's attach, and so take this machine's traffic.
//
// The engine being the helper's copy, a newer CLI of the same protocol does not
// bring a newer engine with it. phase up updates the helper the next time it runs in
// a terminal, where it can ask for the password; until then, where nobody is there
// to ask, the installed one is used as it is.
const ProtocolVersion = 2

// Operations.
const (
	OpStatus = "status"
	OpAttach = "attach"
	OpUpdate = "update"
	OpPing   = "ping"
	OpDown   = "down"
)

// Request is one message to the helper.
type Request struct {
	Op      string   `json:"op"`
	Attach  *Attach  `json:"attach,omitempty"`
	Domains []string `json:"domains,omitempty"`
}

// Attach hands the helper an engine. It is sent on the channel the helper gave the
// engine (OpenChannel), which stays open for the engine's whole life: when it closes,
// or the engine stops answering, the helper steps aside at once.
type Attach struct {
	EnginePublicKey string   `json:"enginePublicKey"`
	EnginePort      int      `json:"enginePort"`
	Domains         []string `json:"domains"`
	Routes          []string `json:"routes"`
}

// Reply is the helper's answer.
type Reply struct {
	Error string `json:"error,omitempty"`
	// Refused says the helper will not take this program as its engine, now or on
	// another try: it is not the program the helper was installed with. Error says
	// why, in words for the user.
	Refused bool `json:"refused,omitempty"`
	// Channel says the engine's end of a channel comes with this reply.
	Channel       bool    `json:"channel,omitempty"`
	Status        *Status `json:"status,omitempty"`
	PeerPublicKey string  `json:"peerPublicKey,omitempty"`
}

// Refusal is the error of a reply with Refused set. Asking again changes nothing.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

// Status is the helper's state. It holds no credential.
type Status struct {
	Protocol int    `json:"protocol"`
	Version  string `json:"version"`
	Device   string `json:"device,omitempty"`
	Attached bool   `json:"attached"`
	// EnginePID is the process of the engine that is attached, when the helper's
	// system can say. phase down stops it, so that it doesn't attach again.
	EnginePID int       `json:"enginePid,omitempty"`
	Capturing bool      `json:"capturing"`
	Reason    string    `json:"reason,omitempty"`
	Since     time.Time `json:"since"`
	Pinned    string    `json:"pinned,omitempty"`
	// Domains are the names whose DNS is sent to the tunnel: the ones an entry is
	// in place for, which may be fewer than the engine asked for.
	Domains []string  `json:"domains,omitempty"`
	Routes  []string  `json:"routes,omitempty"`
	Retry   time.Time `json:"retry,omitempty"`
	// RoutesLeft are capture routes the helper added and couldn't remove when it
	// stepped aside. Until they go, what they cover is still sent into the tunnel.
	RoutesLeft []string `json:"routesLeft,omitempty"`
}

// ErrNotRunning means nothing answered on the socket.
var ErrNotRunning = errors.New("the Phase tunnel helper isn't running")

// Conn is one open connection to the helper.
type Conn struct {
	conn    net.Conn
	reader  *bufio.Reader
	encoder *json.Encoder
}

// Dial opens the helper's socket.
func Dial(path string) (*Conn, error) {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotRunning, err)
	}
	return &Conn{conn: conn, reader: bufio.NewReader(conn), encoder: json.NewEncoder(conn)}, nil
}

// Wrap uses an existing connection, for the helper's side and tests.
func Wrap(conn net.Conn) *Conn {
	return &Conn{conn: conn, reader: bufio.NewReader(conn), encoder: json.NewEncoder(conn)}
}

// Send writes one message.
func (c *Conn) Send(message any) error {
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return c.encoder.Encode(message)
}

// MaxMessage bounds one message. The largest, an attach, lists the names and routes
// to capture, and fits in a small part of it.
const MaxMessage = 256 << 10

// ErrTooLong means a message ran past MaxMessage before its line ended.
var ErrTooLong = errors.New("the message is too long")

// Receive reads one message, waiting at most wait.
func (c *Conn) Receive(message any, wait time.Duration) error {
	_ = c.conn.SetReadDeadline(time.Now().Add(wait))
	var line []byte
	for {
		chunk, err := c.reader.ReadSlice('\n')
		if len(line)+len(chunk) > MaxMessage {
			return ErrTooLong
		}
		line = append(line, chunk...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
	return json.Unmarshal(line, message)
}

// Call sends a request and waits for the reply.
func (c *Conn) Call(request Request, wait time.Duration) (Reply, error) {
	var reply Reply
	if err := c.Send(request); err != nil {
		return reply, err
	}
	if err := c.Receive(&reply, wait); err != nil {
		return reply, err
	}
	if reply.Refused {
		return reply, &Refusal{Reason: reply.Error}
	}
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	return reply, nil
}

// Close closes the connection.
func (c *Conn) Close() error { return c.conn.Close() }

// Ask makes one request on a fresh connection.
func Ask(path string, request Request, wait time.Duration) (Reply, error) {
	conn, err := Dial(path)
	if err != nil {
		return Reply{}, err
	}
	defer conn.Close()
	return conn.Call(request, wait)
}
