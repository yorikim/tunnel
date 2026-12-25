package server_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yorikim/tunnel/internal/client"
	"github.com/yorikim/tunnel/internal/proto"
	"github.com/yorikim/tunnel/internal/server"
)

const token = "secret"

type testServer struct{ http, control string }

func startServer(t *testing.T, change func(*server.Config)) testServer {
	t.Helper()
	cfg := server.Config{
		PublicURL:   "http://tunnel.test",
		ControlAddr: "127.0.0.1:0",
		Token:       token,
		TCPPortMin:  20000,
		TCPPortMax:  29999,
	}
	if change != nil {
		change(&cfg)
	}
	s, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	httpLn, controlLn := listen(t), listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, httpLn, controlLn) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("server: %v", err)
		}
	})
	return testServer{httpLn.Addr().String(), controlLn.Addr().String()}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// startClient runs a client and returns the URLs of its successive connects.
func startClient(t *testing.T, cfg client.Config) <-chan string {
	t.Helper()
	urls := make(chan string, 10)
	cfg.Token = token
	cfg.OnConnect = func(u string) { urls <- u }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("client: %v", err)
		}
	})
	return urls
}

func wait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("timed out")
		panic("unreachable")
	}
}

// visitor returns an HTTP client that sends every request to the server.
func visitor(s testServer) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("tcp", s.http)
			},
		},
	}
}

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	res, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

func localService(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func TestHTTPRequestArrivesUnchanged(t *testing.T) {
	target := localService(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h := r.Header
		w.WriteHeader(http.StatusTeapot)
		fmt.Fprintf(w, "%s %s %s %s for=%s host=%s proto=%s", r.Method, r.Host, r.RequestURI, body,
			h.Get("X-Forwarded-For"), h.Get("X-Forwarded-Host"), h.Get("X-Forwarded-Proto"))
	})
	s := startServer(t, func(c *server.Config) { c.PublicURL = "https://tunnel.test" })
	u := wait(t, startClient(t, client.Config{Server: s.control, Kind: proto.HTTP, Target: target, Subdomain: "Demo"}))
	if u != "https://demo.tunnel.test" {
		t.Fatalf("url = %s", u)
	}

	res, err := visitor(s).Post("http://demo.tunnel.test/a%2Fb?x=1;y=%zz", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	want := "POST demo.tunnel.test /a%2Fb?x=1;y=%zz hello for=127.0.0.1 host=demo.tunnel.test proto=https"
	if res.StatusCode != http.StatusTeapot || string(body) != want {
		t.Errorf("got  %d %s\nwant 418 %s", res.StatusCode, body, want)
	}
}

func TestRewriteHost(t *testing.T) {
	target := localService(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Host) })
	s := startServer(t, nil)
	u := wait(t, startClient(t, client.Config{Server: s.control, Kind: proto.HTTP, Target: target, RewriteHost: true}))
	if _, body := get(t, visitor(s), u); body != target {
		t.Errorf("host = %s, want %s", body, target)
	}
}

func TestHTTPErrors(t *testing.T) {
	dead := listen(t)
	dead.Close()
	s := startServer(t, nil)
	u := wait(t, startClient(t, client.Config{Server: s.control, Kind: proto.HTTP, Target: dead.Addr().String()}))

	if code, _ := get(t, visitor(s), u); code != http.StatusBadGateway {
		t.Errorf("local service down: got %d, want 502", code)
	}
	for _, host := range []string{"nobody.tunnel.test", "tunnel.test", "other.example"} {
		if code, _ := get(t, visitor(s), "http://"+host); code != http.StatusNotFound {
			t.Errorf("%s: got %d, want 404", host, code)
		}
	}
}

func TestStreamingResponseIsNotBuffered(t *testing.T) {
	release := make(chan struct{})
	target := localService(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "second\n")
	})
	s := startServer(t, nil)
	u := wait(t, startClient(t, client.Config{Server: s.control, Kind: proto.HTTP, Target: target}))
	res, err := visitor(s).Get(u)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	defer res.Body.Close()
	r := bufio.NewReader(res.Body)
	first, err := r.ReadString('\n') // would time out if the start were held back
	close(release)
	second, _ := r.ReadString('\n')
	if err != nil || first+second != "first\nsecond\n" {
		t.Errorf("got %q %q, %v", first, second, err)
	}
}

// Covers WebSocket: after the 101 answer both proxies must pass raw bytes.
func TestUpgradedConnection(t *testing.T) {
	target := localService(t, func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		io.Copy(conn, rw)
	})
	s := startServer(t, nil)
	u, _ := url.Parse(wait(t, startClient(t, client.Config{Server: s.control, Kind: proto.HTTP, Target: target})))

	conn, err := net.Dial("tcp", s.http)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n", u.Host)
	r := bufio.NewReader(conn)
	res, err := http.ReadResponse(r, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("res = %v, err = %v", res, err)
	}
	for _, msg := range []string{"ping\n", "pong\n"} {
		io.WriteString(conn, msg)
		if got, err := r.ReadString('\n'); got != msg {
			t.Fatalf("got %q, %v; want %q", got, err, msg)
		}
	}
}

// The service answers only after the visitor has finished sending, which works
// only if the half-close travels through the tunnel.
func TestTCPHalfClose(t *testing.T) {
	ln := listen(t)
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			data, _ := io.ReadAll(conn)
			conn.Write(data)
			conn.Close()
		}
	}()
	s := startServer(t, nil)
	u := wait(t, startClient(t, client.Config{Server: s.control, Kind: proto.TCP, Target: ln.Addr().String()}))
	port := u[strings.LastIndex(u, ":")+1:]

	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	want := make([]byte, 5<<20)
	rand.Read(want)
	conn.Write(want)
	conn.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("got %d bytes, err %v; want %d equal bytes", len(got), err, len(want))
	}
}

func TestRefusals(t *testing.T) {
	s := startServer(t, nil)
	wait(t, startClient(t, client.Config{Server: s.control, Kind: proto.HTTP, Target: "127.0.0.1:1", Subdomain: "taken"}))

	for name, tc := range map[string]struct {
		cfg  client.Config
		want string
	}{
		"token":     {client.Config{Token: "wrong", Kind: proto.HTTP}, "invalid token"},
		"taken":     {client.Config{Token: token, Kind: proto.HTTP, Subdomain: "taken"}, "already in use"},
		"subdomain": {client.Config{Token: token, Kind: proto.HTTP, Subdomain: "a.b"}, "invalid subdomain"},
		"port":      {client.Config{Token: token, Kind: proto.TCP, Port: 22}, "outside the allowed range"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.cfg.Server = s.control
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := client.Run(ctx, tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The client loses its connection while the server still believes it is alive,
// as after a Wi-Fi change. The client must get the same address back.
func TestReconnectKeepsAddress(t *testing.T) {
	for _, kind := range []string{proto.HTTP, proto.TCP} {
		t.Run(kind, func(t *testing.T) {
			s := startServer(t, nil)
			relay := listen(t)
			defer relay.Close()
			clientSide := make(chan net.Conn, 10)
			go func() {
				for {
					in, err := relay.Accept()
					if err != nil {
						return
					}
					out, err := net.Dial("tcp", s.control)
					if err != nil {
						in.Close()
						return
					}
					t.Cleanup(func() { out.Close() })
					go io.Copy(out, in) // out stays open when in is cut
					go io.Copy(in, out)
					clientSide <- in
				}
			}()
			target := localService(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
			urls := startClient(t, client.Config{Server: relay.Addr().String(), Kind: kind, Target: target})

			first := wait(t, urls)
			wait(t, clientSide).Close()
			if second := wait(t, urls); second != first {
				t.Fatalf("url changed from %s to %s", first, second)
			}

			visit, c := first, visitor(s)
			if kind == proto.TCP {
				visit = "http://127.0.0.1" + first[strings.LastIndex(first, ":"):]
				c = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
			}
			// The client announces the URL slightly before the server is done.
			var code int
			for range 50 {
				if code, _ = get(t, c, visit); code == http.StatusOK {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Errorf("status after reconnect = %d", code)
		})
	}
}

func TestTLS(t *testing.T) {
	certFile, keyFile, pool := selfSigned(t)
	s := startServer(t, func(c *server.Config) {
		c.PublicURL, c.TLSCert, c.TLSKey = "https://tunnel.test", certFile, keyFile
	})

	target := localService(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	u := wait(t, startClient(t, client.Config{
		Server: s.control,
		TLS:    &tls.Config{RootCAs: pool, ServerName: "tunnel.test"},
		Kind:   proto.HTTP,
		Target: target,
	}))

	c := visitor(s)
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
	if code, body := get(t, c, u); code != http.StatusOK || body != "ok" {
		t.Errorf("got %d %q", code, body)
	}
}

func selfSigned(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tunnel.test"},
		DNSNames:     []string{"tunnel.test", "*.tunnel.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certFile, keyFile = filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certFile, keyFile, pool
}
