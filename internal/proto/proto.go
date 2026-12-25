// Package proto holds everything the tunnel server and client must agree on:
// the handshake, the multiplexer settings and the way raw streams are joined.
//
// A connection starts with one Hello from the client and one Reply from the
// server. After a successful Reply both sides switch the same connection to
// yamux, and the server opens one stream per incoming public connection.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// Version changes whenever the handshake or stream format becomes incompatible.
const Version = 1

// HandshakeTimeout bounds how long either side waits for the handshake.
const HandshakeTimeout = 10 * time.Second

const maxMessageSize = 4096

// Tunnel kinds.
const (
	HTTP = "http"
	TCP  = "tcp"
)

// Hello is the first message, sent by the client.
type Hello struct {
	Version int    `json:"version"`
	Token   string `json:"token"`
	// ClientID is a random secret of one client process. It lets a client that
	// lost its connection take its own address back before the server has
	// noticed that the old connection is dead.
	ClientID string `json:"client_id"`
	Kind     string `json:"kind"`
	// Subdomain is the wanted name of an HTTP tunnel; empty means a random one.
	Subdomain string `json:"subdomain,omitempty"`
	// Port is the wanted public port of a TCP tunnel; 0 means any free one.
	Port int `json:"port,omitempty"`
}

// Reply is the server's answer to Hello. A non-empty Error means a refusal.
type Reply struct {
	Error     string `json:"error,omitempty"`
	URL       string `json:"url,omitempty"`
	Subdomain string `json:"subdomain,omitempty"`
	Port      int    `json:"port,omitempty"`
}

// WriteMessage sends v as length-prefixed JSON.
func WriteMessage(w io.Writer, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > maxMessageSize {
		return errors.New("handshake message is too large")
	}
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(body)))
	_, err = w.Write(append(msg, body...))
	return err
}

// ReadMessage reads one message and never consumes bytes past its end, so the
// connection can be handed over to yamux right after it.
func ReadMessage(r io.Reader, v any) error {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint16(size[:])
	if n > maxMessageSize {
		return errors.New("handshake message is too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("malformed handshake message: %w", err)
	}
	return nil
}

// MuxConfig returns the yamux settings used by both sides.
func MuxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.KeepAliveInterval = 15 * time.Second
	// The timer starts when one direction is closed, not when the stream goes
	// idle, so the 5 minute default would cut long half-closed transfers.
	c.StreamCloseTimeout = time.Hour
	c.LogOutput = io.Discard
	return c
}

// Pipe copies data between a and b in both directions until both are done, then
// closes them. The end of one direction is passed on as a half-close, so a peer
// that finished sending can still receive the rest of the answer.
func Pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	forward := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err == nil {
			err = closeWrite(dst)
		}
		if err != nil {
			// One side is broken: wake up the opposite direction as well.
			now := time.Now()
			a.SetDeadline(now)
			b.SetDeadline(now)
		}
	}
	wg.Add(2)
	go forward(a, b)
	go forward(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

func closeWrite(c net.Conn) error {
	switch c := c.(type) {
	case *yamux.Stream:
		return c.Close() // closes only the sending direction
	case interface{ CloseWrite() error }:
		return c.CloseWrite()
	default:
		return c.Close()
	}
}
