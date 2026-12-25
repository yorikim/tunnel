package server

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"sync"
)

var subdomainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validSubdomain(s string) bool { return subdomainPattern.MatchString(s) }

// tunnel is one public address and the client connection behind it.
type tunnel struct {
	clientID string
	conn     net.Conn
	url      string

	subdomain string       // HTTP only
	proxy     http.Handler // HTTP only; nil until the client is ready

	port     int          // TCP only
	listener net.Listener // TCP only
}

// close releases the public address at once. The connection is closed in the
// background, because closing a dead TLS connection can block for seconds.
func (t *tunnel) close() {
	if t.listener != nil {
		t.listener.Close()
	}
	go t.conn.Close()
}

// registry keeps track of which public addresses are taken.
type registry struct {
	tcpHost          string
	portMin, portMax int

	mu   sync.Mutex
	http map[string]*tunnel // by subdomain
	tcp  map[int]*tunnel    // by port
}

func newRegistry(tcpHost string, portMin, portMax int) *registry {
	return &registry{
		tcpHost: tcpHost,
		portMin: portMin,
		portMax: portMax,
		http:    make(map[string]*tunnel),
		tcp:     make(map[int]*tunnel),
	}
}

// reserveHTTP takes t.subdomain for t.
func (r *registry) reserveHTTP(t *tunnel) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old := r.http[t.subdomain]; old != nil {
		if old.clientID != t.clientID {
			return fmt.Errorf("subdomain %q is already in use", t.subdomain)
		}
		old.close()
	}
	r.http[t.subdomain] = t
	return nil
}

// reserveTCP starts listening on the wanted port, or on any free one if want is 0.
func (r *registry) reserveTCP(t *tunnel, want int) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if want != 0 {
		if want < r.portMin || want > r.portMax {
			return fmt.Errorf("port %d is outside the allowed range %d-%d", want, r.portMin, r.portMax)
		}
		if old := r.tcp[want]; old != nil {
			if old.clientID != t.clientID {
				return fmt.Errorf("port %d is already in use", want)
			}
			old.close()
			delete(r.tcp, want)
		}
		if !r.listen(t, want) {
			return fmt.Errorf("port %d is not available", want)
		}
		return nil
	}

	size := r.portMax - r.portMin + 1
	start := rand.IntN(size)
	for i := range size {
		port := r.portMin + (start+i)%size
		if r.tcp[port] == nil && r.listen(t, port) {
			return nil
		}
	}
	return errors.New("no free TCP ports left")
}

func (r *registry) listen(t *tunnel, port int) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort(r.tcpHost, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	t.listener, t.port = ln, port
	r.tcp[port] = t
	return true
}

// publish makes a reserved HTTP tunnel visible to visitors.
func (r *registry) publish(t *tunnel, proxy http.Handler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t.proxy = proxy
}

// proxy returns the handler of an HTTP tunnel, or nil if there is none.
func (r *registry) proxy(subdomain string) http.Handler {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := r.http[subdomain]; t != nil {
		return t.proxy
	}
	return nil
}

// remove frees the address of t, unless a newer tunnel has already taken it.
func (r *registry) remove(t *tunnel) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.http[t.subdomain] == t {
		delete(r.http, t.subdomain)
	}
	if r.tcp[t.port] == t {
		delete(r.tcp, t.port)
	}
	t.close()
}

func (r *registry) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.http {
		t.close()
	}
	for _, t := range r.tcp {
		t.close()
	}
}
