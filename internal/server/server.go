// Package server implements the public side of the tunnel: it accepts clients on
// the control port and forwards public HTTP and TCP traffic to them.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/yorikim/tunnel/internal/proto"
)

// Config describes a server.
type Config struct {
	// PublicURL is how visitors reach the server, e.g. https://example.com.
	// HTTP tunnels become subdomains of its host.
	PublicURL string
	// HTTPAddr is where public HTTP traffic is accepted.
	HTTPAddr string
	// ControlAddr is where clients connect. TCP tunnels listen on the same host.
	ControlAddr string
	// Token is the shared secret every client must present.
	Token string
	// TCPPortMin and TCPPortMax bound the public ports of TCP tunnels.
	TCPPortMin, TCPPortMax int
	// TLSCert and TLSKey are PEM files. When set, both listeners use TLS.
	TLSCert, TLSKey string
	// ACMEDir, if set, enables TLS with certificates that are obtained from
	// Let's Encrypt automatically and kept in this directory. Port 80 is then
	// also served: it answers domain checks and redirects visitors to HTTPS.
	ACMEDir string
}

// Server is a tunnel server.
type Server struct {
	cfg       Config
	publicURL *url.URL
	domain    string
	tokenHash [sha256.Size]byte
	tls       *tls.Config
	certs     *certificates // nil unless certificates are automatic
	tunnels   *registry
}

// New validates cfg and returns a server that is ready to run.
func New(cfg Config) (*Server, error) {
	if cfg.Token == "" {
		return nil, errors.New("a token is required")
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("invalid public URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid public URL %q: want http(s)://host[:port]", cfg.PublicURL)
	}
	if cfg.TCPPortMin < 1 || cfg.TCPPortMax > 65535 || cfg.TCPPortMin > cfg.TCPPortMax {
		return nil, fmt.Errorf("invalid TCP port range %d-%d", cfg.TCPPortMin, cfg.TCPPortMax)
	}
	tcpHost, _, err := net.SplitHostPort(cfg.ControlAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid control address: %w", err)
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return nil, errors.New("TLS needs both a certificate and a key")
	}

	s := &Server{
		cfg:       cfg,
		publicURL: u,
		domain:    strings.ToLower(u.Hostname()),
		tokenHash: sha256.Sum256([]byte(cfg.Token)),
		tunnels:   newRegistry(tcpHost, cfg.TCPPortMin, cfg.TCPPortMax),
	}
	if cfg.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("load TLS certificate: %w", err)
		}
		s.tls = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	if cfg.ACMEDir != "" {
		if s.tls != nil {
			return nil, errors.New("use either automatic certificates or certificate files, not both")
		}
		if u.Scheme != "https" || u.Port() != "" {
			return nil, errors.New("automatic certificates need a public URL like https://example.com, without a port")
		}
		s.certs, err = newCertificates(s.domain, cfg.ACMEDir, func(host string) bool {
			return s.tunnels.proxy(s.subdomain(host)) != nil
		})
		if err != nil {
			return nil, err
		}
		s.tls = s.certs.TLSConfig()
		s.tls.MinVersion = tls.VersionTLS12
	}
	return s, nil
}

// Run listens on the configured addresses and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	httpLn, err := net.Listen("tcp", s.cfg.HTTPAddr)
	if err != nil {
		return err
	}
	controlLn, err := net.Listen("tcp", s.cfg.ControlAddr)
	if err != nil {
		httpLn.Close()
		return err
	}
	if s.certs != nil {
		host, _, _ := net.SplitHostPort(s.cfg.HTTPAddr)
		plainLn, err := net.Listen("tcp", net.JoinHostPort(host, "80"))
		if err != nil {
			httpLn.Close()
			controlLn.Close()
			return err
		}
		plain := &http.Server{
			Handler:           s.certs.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
		}
		defer plain.Close()
		go plain.Serve(plainLn)
		go s.certs.prepare()
	}
	log.Printf("public traffic on %s, clients on %s, tunnels at %s",
		httpLn.Addr(), controlLn.Addr(), s.httpURL("*"))
	return s.Serve(ctx, httpLn, controlLn)
}

// Serve is Run on listeners that are already open. It closes them on return.
func (s *Server) Serve(ctx context.Context, httpLn, controlLn net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	public := &http.Server{
		Handler:   s,
		TLSConfig: s.tls,
		// Also limits the TLS handshake, and the first one for a new name waits
		// until its certificate is issued.
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if s.tls != nil {
		controlLn = tls.NewListener(controlLn, s.tls)
	}

	errs := make(chan error, 2)
	go func() {
		if s.tls != nil {
			errs <- public.ServeTLS(httpLn, "", "")
		} else {
			errs <- public.Serve(httpLn)
		}
	}()
	go func() { errs <- s.serveControl(controlLn) }()

	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}

	controlLn.Close()
	// Let requests in flight finish before the tunnels under them go away.
	shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if public.Shutdown(shutdownCtx) != nil {
		public.Close()
	}
	s.tunnels.closeAll()
	return err
}

func (s *Server) serveControl(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Running out of file descriptors must not take the server down.
			log.Printf("accept client: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer conn.Close()
			if err := s.handleClient(conn); err != nil {
				log.Printf("client %s: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

// handleClient runs one client connection from the handshake to its end.
func (s *Server) handleClient(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(proto.HandshakeTimeout))
	var hello proto.Hello
	if err := proto.ReadMessage(conn, &hello); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	t, err := s.register(conn, hello)
	if err != nil {
		proto.WriteMessage(conn, proto.Reply{Error: err.Error()})
		return fmt.Errorf("refused: %w", err)
	}
	defer s.tunnels.remove(t)

	reply := proto.Reply{URL: t.url, Subdomain: t.subdomain, Port: t.port}
	if err := proto.WriteMessage(conn, reply); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	conn.SetDeadline(time.Time{})

	session, err := yamux.Server(conn, proto.MuxConfig())
	if err != nil {
		return err
	}
	defer session.Close()
	if t.listener != nil {
		go serveTCP(t.listener, session)
	} else {
		s.tunnels.publish(t, newProxy(s.publicURL.Scheme, session))
	}
	log.Printf("%s opened by %s", t.url, conn.RemoteAddr())

	<-session.CloseChan()
	log.Printf("%s closed", t.url)
	return nil
}

// register checks the client's request and reserves a public address for it.
func (s *Server) register(conn net.Conn, hello proto.Hello) (*tunnel, error) {
	// Hashing first makes the comparison independent of the token's length.
	got := sha256.Sum256([]byte(hello.Token))
	if subtle.ConstantTimeCompare(got[:], s.tokenHash[:]) != 1 {
		return nil, errors.New("invalid token")
	}
	if hello.Version != proto.Version {
		return nil, fmt.Errorf("protocol version mismatch: server %d, client %d", proto.Version, hello.Version)
	}
	if hello.ClientID == "" {
		return nil, errors.New("client id is missing")
	}

	t := &tunnel{clientID: hello.ClientID, conn: conn}
	switch hello.Kind {
	case proto.HTTP:
		t.subdomain = strings.ToLower(hello.Subdomain)
		if t.subdomain == "" {
			t.subdomain = strings.ToLower(rand.Text()[:10])
		} else if !validSubdomain(t.subdomain) {
			return nil, fmt.Errorf("invalid subdomain %q: use letters, digits and inner hyphens, up to 63 characters", hello.Subdomain)
		}
		t.url = s.httpURL(t.subdomain)
		return t, s.tunnels.reserveHTTP(t)
	case proto.TCP:
		if err := s.tunnels.reserveTCP(t, hello.Port); err != nil {
			return nil, err
		}
		t.url = "tcp://" + net.JoinHostPort(s.domain, fmt.Sprint(t.port))
		return t, nil
	default:
		return nil, fmt.Errorf("unknown tunnel kind %q", hello.Kind)
	}
}

func (s *Server) httpURL(subdomain string) string {
	return s.publicURL.Scheme + "://" + subdomain + "." + s.publicURL.Host
}

// ServeHTTP forwards a public request to the tunnel named by its host.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	proxy := s.tunnels.proxy(s.subdomain(r.Host))
	if proxy == nil {
		http.Error(w, "Tunnel not found", http.StatusNotFound)
		return
	}
	proxy.ServeHTTP(w, r)
}

// subdomain returns the tunnel name in host, or "" if there is none.
func (s *Server) subdomain(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	name, ok := strings.CutSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), "."+s.domain)
	if !ok {
		return ""
	}
	return name
}

// newProxy returns a reverse proxy whose connections are streams of session.
func newProxy(scheme string, session *yamux.Session) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme = "http"
			r.Out.URL.Host = "tunnel" // only a connection pool key, never resolved
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			r.Out.Header["X-Forwarded-For"] = r.In.Header["X-Forwarded-For"]
			r.SetXForwarded()
			// The public scheme is known from the configuration even when TLS
			// ends at a proxy in front of this server.
			r.Out.Header.Set("X-Forwarded-Proto", scheme)
		},
		Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return session.Open()
			},
			DisableCompression:  true, // pass bodies through untouched
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     90 * time.Second,
		},
		FlushInterval: -1, // streaming responses must not be held back
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				log.Printf("%s %s: %v", r.Method, r.Host, err)
			}
			http.Error(w, "Tunnel is not responding", http.StatusBadGateway)
		},
	}
}

// serveTCP forwards every connection accepted by ln into its own stream.
func serveTCP(ln net.Listener, session *yamux.Session) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept on %s: %v", ln.Addr(), err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			stream, err := session.Open()
			if err != nil {
				conn.Close()
				return
			}
			proto.Pipe(conn, stream)
		}()
	}
}
