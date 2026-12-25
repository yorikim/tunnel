package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

// Let's Encrypt allows 50 new certificates a week for a registered domain and
// all its subdomains together. Stopping at half of that keeps short-lived tunnel
// names from blocking certificates for the other sites of the same domain.
const (
	maxNewCerts   = 25
	newCertsReset = 7 * 24 * time.Hour
)

// certificates obtains and renews Let's Encrypt certificates on first use.
type certificates struct {
	*autocert.Manager
	domain string
	dir    string
	// isOpen reports whether a tunnel with this host is open.
	isOpen func(host string) bool
}

func newCertificates(domain, dir string, isOpen func(string) bool) (*certificates, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("certificate directory: %w", err)
	}
	c := &certificates{domain: domain, dir: dir, isOpen: isOpen}
	c.Manager = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(dir),
		HostPolicy: c.allow,
	}
	return c, nil
}

// allow decides whether host may have a certificate. Without it anyone could
// use up the weekly limit by connecting with made-up names.
func (c *certificates) allow(_ context.Context, host string) error {
	host = strings.TrimSuffix(host, ".")
	if host == c.domain || c.exists(host) {
		return nil
	}
	if !c.isOpen(host) {
		return fmt.Errorf("no certificate for %q: no such tunnel", host)
	}
	issued, err := c.issuedLately()
	if err != nil {
		return err
	}
	if issued >= maxNewCerts {
		err := fmt.Errorf("no certificate for %q: %d were issued within a week, reuse an earlier subdomain", host, issued)
		log.Print(err)
		return err
	}
	return nil
}

// The files are named by autocert.DirCache: "host" for an ECDSA certificate and
// "host+rsa" for one made for a client without ECDSA support.

func (c *certificates) exists(host string) bool {
	if host != filepath.Base(host) {
		return false
	}
	for _, name := range []string{host, host + "+rsa"} {
		if _, err := os.Stat(filepath.Join(c.dir, name)); err == nil {
			return true
		}
	}
	return false
}

func (c *certificates) issuedLately() (int, error) {
	files, err := os.ReadDir(c.dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range files {
		if !strings.HasSuffix(strings.TrimSuffix(f.Name(), "+rsa"), "."+c.domain) {
			continue
		}
		info, err := f.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if time.Since(info.ModTime()) < newCertsReset {
			n++
		}
	}
	return n, nil
}

// prepare gets the certificate of the base domain ahead of the first client and
// shows in the log whether issuing works at all.
func (c *certificates) prepare() {
	_, err := c.GetCertificate(&tls.ClientHelloInfo{
		ServerName:   c.domain,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	})
	if err != nil {
		log.Printf("certificate for %s: %v", c.domain, err)
		return
	}
	log.Printf("certificate for %s is ready", c.domain)
}
