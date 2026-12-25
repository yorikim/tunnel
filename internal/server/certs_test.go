package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCertificatePolicy(t *testing.T) {
	const domain = "tunnel.test"
	allowed := func(c *certificates, host string) bool {
		return c.allow(context.Background(), host) == nil
	}
	setup := func(t *testing.T, issued int, age time.Duration) *certificates {
		c, err := newCertificates(domain, t.TempDir(), func(host string) bool { return host == "open."+domain })
		if err != nil {
			t.Fatal(err)
		}
		// Files of autocert that are not certificates of tunnels do not count.
		names := []string{"acme_account+key", domain, "x." + domain + "+token"}
		for i := range issued {
			names = append(names, fmt.Sprintf("old%d.%s", i, domain))
		}
		for _, name := range names {
			path := filepath.Join(c.dir, name)
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			modified := time.Now().Add(-age)
			if err := os.Chtimes(path, modified, modified); err != nil {
				t.Fatal(err)
			}
		}
		return c
	}

	t.Run("below the limit", func(t *testing.T) {
		c := setup(t, maxNewCerts-1, time.Hour)
		for host, want := range map[string]bool{
			domain:                 true,
			"open." + domain:       true,
			"open." + domain + ".": true,
			"old0." + domain:       true,
			"closed." + domain:     false,
			"other.example":        false,
			"../" + domain:         false,
		} {
			if got := allowed(c, host); got != want {
				t.Errorf("allow(%q) = %v, want %v", host, got, want)
			}
		}
	})
	t.Run("at the limit", func(t *testing.T) {
		c := setup(t, maxNewCerts, time.Hour)
		for host, want := range map[string]bool{domain: true, "old0." + domain: true, "open." + domain: false} {
			if got := allowed(c, host); got != want {
				t.Errorf("allow(%q) = %v, want %v", host, got, want)
			}
		}
	})
	t.Run("the limit expires", func(t *testing.T) {
		if c := setup(t, maxNewCerts, newCertsReset+time.Hour); !allowed(c, "open."+domain) {
			t.Error("a new certificate is refused")
		}
	})
}

func TestACMEConfig(t *testing.T) {
	base := Config{Token: "x", ControlAddr: ":0", TCPPortMin: 1, TCPPortMax: 2, ACMEDir: t.TempDir()}
	for url, ok := range map[string]bool{
		"https://tunnel.test":      true,
		"http://tunnel.test":       false,
		"https://tunnel.test:8443": false,
	} {
		cfg := base
		cfg.PublicURL = url
		s, err := New(cfg)
		if (err == nil) != ok {
			t.Errorf("New(%s): err = %v", url, err)
		}
		if err != nil {
			continue
		}
		w := httptest.NewRecorder()
		s.certs.HTTPHandler(nil).ServeHTTP(w, httptest.NewRequest("GET", "http://demo.tunnel.test/a?b=1", nil))
		if got := w.Header().Get("Location"); got != "https://demo.tunnel.test/a?b=1" {
			t.Errorf("redirect to %q", got)
		}
	}
}
