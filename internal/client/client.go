// Package client implements the private side of the tunnel: it keeps a
// connection to the server and forwards incoming traffic to a local address.
package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/yorikim/tunnel/internal/proto"
)

const (
	dialTimeout = 10 * time.Second
	minBackoff  = time.Second
	maxBackoff  = 30 * time.Second
)

// Config describes one tunnel.
type Config struct {
	Server string      // control address of the server, host:port
	TLS    *tls.Config // settings for a TLS connection to the server, nil for plain TCP
	Token  string
	Kind   string // proto.HTTP or proto.TCP
	Target string // local host:port that receives the traffic

	Subdomain   string // wanted name of an HTTP tunnel, empty for a random one
	RewriteHost bool   // send Target instead of the public name in Host
	Port        int    // wanted public port of a TCP tunnel, 0 for any

	// OnConnect, if set, is called with the public URL after every connect.
	OnConnect func(url string)
	// OnDisconnect, if set, is called when the connection fails or is lost,
	// with the time left until the next attempt.
	OnDisconnect func(reason error, retryIn time.Duration)
}

// refusedError is an answer of the server that a retry would not change.
type refusedError struct{ reason string }

func (e refusedError) Error() string { return "server refused the tunnel: " + e.reason }

// Run keeps the tunnel open, reconnecting when the connection is lost. It
// returns nil when ctx is cancelled and an error when the server refuses.
func Run(ctx context.Context, cfg Config) error {
	c := &client{Config: cfg, id: rand.Text()}
	backoff := minBackoff
	for {
		connected, err := c.connect(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if refused := (refusedError{}); errors.As(err, &refused) {
			return refused
		}
		if connected {
			backoff = minBackoff
		}
		if c.OnDisconnect != nil {
			c.OnDisconnect(err, backoff)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

type client struct {
	Config
	id string
}

// connect opens the tunnel and serves it until the connection ends. It reports
// whether the tunnel was established and why it ended.
func (c *client) connect(ctx context.Context) (connected bool, err error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return false, fmt.Errorf("cannot reach the server: %w", err)
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	conn.SetDeadline(time.Now().Add(proto.HandshakeTimeout))
	err = proto.WriteMessage(conn, proto.Hello{
		Version:   proto.Version,
		Token:     c.Token,
		ClientID:  c.id,
		Kind:      c.Kind,
		Subdomain: c.Subdomain,
		Port:      c.Port,
	})
	if err != nil {
		return false, fmt.Errorf("handshake failed: %w", err)
	}
	var reply proto.Reply
	if err := proto.ReadMessage(conn, &reply); err != nil {
		return false, fmt.Errorf("handshake failed (does the server expect TLS?): %w", err)
	}
	if reply.Error != "" {
		return false, refusedError{reply.Error}
	}
	conn.SetDeadline(time.Time{})

	// Ask for the same address after a reconnect, so the URL stays valid.
	c.Subdomain, c.Port = reply.Subdomain, reply.Port

	session, err := yamux.Client(conn, proto.MuxConfig())
	if err != nil {
		return false, err
	}
	defer session.Close()
	if c.OnConnect != nil {
		c.OnConnect(reply.URL)
	}

	if c.Kind == proto.HTTP {
		c.serveHTTP(session)
	} else {
		c.serveTCP(session)
	}
	return true, errors.New("connection to the server is lost")
}

func (c *client) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if c.TLS != nil {
		return (&tls.Dialer{Config: c.TLS}).DialContext(ctx, "tcp", c.Server)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", c.Server)
}

// serveTCP joins every incoming stream with a new connection to the target.
func (c *client) serveTCP(session *yamux.Session) {
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		go func() {
			local, err := net.DialTimeout("tcp", c.Target, dialTimeout)
			if err != nil {
				log.Printf("cannot reach %s: %v", c.Target, err)
				stream.Close()
				return
			}
			log.Printf("connection forwarded to %s", c.Target)
			proto.Pipe(local, stream)
		}()
	}
}

// serveHTTP answers the HTTP requests arriving in the session's streams. The
// client parses HTTP itself, rather than copying bytes, to log requests and to
// explain to the visitor when the local service is down.
func (c *client) serveHTTP(session *yamux.Session) {
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
		DisableCompression:  true, // pass bodies through untouched
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}
	defer transport.CloseIdleConnections()

	type startKey struct{}
	logRequest := func(r *http.Request, result string) {
		start, _ := r.Context().Value(startKey{}).(time.Time)
		log.Printf("%s %s %s %s", r.Method, r.URL.EscapedPath(), result, time.Since(start).Round(time.Millisecond))
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme = "http"
			r.Out.URL.Host = c.Target
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			if c.RewriteHost {
				r.Out.Host = c.Target
			}
			// Set by the tunnel server; the proxy drops them by default.
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v, ok := r.In.Header[h]; ok {
					r.Out.Header[h] = v
				}
			}
		},
		Transport:     transport,
		FlushInterval: -1, // streaming responses must not be held back
		ModifyResponse: func(res *http.Response) error {
			logRequest(res.Request, fmt.Sprint(res.StatusCode))
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				logRequest(r, err.Error())
			}
			http.Error(w, "The local service behind this tunnel is not responding", http.StatusBadGateway)
		},
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), startKey{}, time.Now())))
	})}
	server.Serve(session)
}
