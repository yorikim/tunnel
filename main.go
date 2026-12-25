// Command tunnel exposes local services to the internet through your own server.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yorikim/tunnel/internal/client"
	"github.com/yorikim/tunnel/internal/proto"
	"github.com/yorikim/tunnel/internal/server"
)

const usage = `Expose local services through your own server.

Usage:
  tunnel server [flags]          run the public server
  tunnel http <target> [flags]   expose a local HTTP service
  tunnel tcp <target> [flags]    expose any local TCP service

<target> is a port (3000) or an address (192.168.0.5:3000).
Run "tunnel <command> -h" to see the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "server":
		err = runServer(ctx, args)
	case proto.HTTP, proto.TCP:
		err = runClient(ctx, cmd, args)
	case "help", "-h", "-help", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q, see \"tunnel help\"", cmd)
	}
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnel:", err)
		os.Exit(1)
	}
}

func runServer(ctx context.Context, args []string) error {
	var cfg server.Config
	fs := flag.NewFlagSet("tunnel server", flag.ContinueOnError)
	fs.StringVar(&cfg.PublicURL, "url", "http://localhost:8080", "public base `URL`; HTTP tunnels are its subdomains")
	fs.StringVar(&cfg.HTTPAddr, "http", ":8080", "`address` for public HTTP traffic")
	fs.StringVar(&cfg.ControlAddr, "control", ":7000", "`address` for tunnel clients")
	fs.StringVar(&cfg.TLSCert, "tls-cert", "", "certificate `file`; enables TLS on both addresses")
	fs.StringVar(&cfg.TLSKey, "tls-key", "", "certificate key `file`")
	fs.StringVar(&cfg.ACMEDir, "acme-dir", "", "get Let's Encrypt certificates automatically and keep them in this `directory`;\nimplies agreement to the Let's Encrypt terms of service")
	token := fs.String("token", "", "shared `secret` for clients (default $TUNNEL_TOKEN)")
	ports := fs.String("tcp-ports", "10000-10100", "public port `range` for TCP tunnels")
	logs := fs.Bool("log", false, "log tunnels, certificates and errors")
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	setLogging(*logs)
	if len(rest) > 0 {
		return fmt.Errorf("unexpected argument %q", rest[0])
	}
	if cfg.Token = envDefault(*token, "TUNNEL_TOKEN"); cfg.Token == "" {
		return errors.New("set a token with --token or TUNNEL_TOKEN")
	}
	if cfg.TCPPortMin, cfg.TCPPortMax, err = parsePortRange(*ports); err != nil {
		return err
	}
	s, err := server.New(cfg)
	if err != nil {
		return err
	}
	return s.Run(ctx)
}

func runClient(ctx context.Context, kind string, args []string) error {
	cfg := client.Config{Kind: kind}
	fs := flag.NewFlagSet("tunnel "+kind+" <target>", flag.ContinueOnError)
	addr := fs.String("server", "", "control `address` of the server (default $TUNNEL_SERVER or localhost:7000)")
	token := fs.String("token", "", "shared `secret` of the server (default $TUNNEL_TOKEN)")
	useTLS := fs.Bool("tls", false, "connect to the server over TLS")
	logs := fs.Bool("log", false, "log incoming traffic")
	if kind == proto.HTTP {
		fs.StringVar(&cfg.Subdomain, "subdomain", "", "wanted `name` (default random)")
		fs.BoolVar(&cfg.RewriteHost, "rewrite-host", false, "replace the Host header with <target>")
	} else {
		fs.IntVar(&cfg.Port, "port", 0, "wanted public `port` (default any free one)")
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	setLogging(*logs)
	if len(rest) != 1 {
		return fmt.Errorf("want exactly one target, for example: tunnel %s 3000", kind)
	}
	if cfg.Target, err = parseTarget(rest[0]); err != nil {
		return err
	}
	if cfg.Token = envDefault(*token, "TUNNEL_TOKEN"); cfg.Token == "" {
		return errors.New("set a token with --token or TUNNEL_TOKEN")
	}
	if cfg.Server = envDefault(*addr, "TUNNEL_SERVER"); cfg.Server == "" {
		cfg.Server = "localhost:7000"
	}
	host, _, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		return fmt.Errorf("invalid server address %q: want host:port", cfg.Server)
	}
	if *useTLS {
		cfg.TLS = &tls.Config{}
	} else if !isLoopback(host) {
		fmt.Fprintln(os.Stderr, "warning: the token and all traffic go to the server unencrypted, use --tls")
	}
	// The state of the tunnel is always shown: without it the address is unknown.
	cfg.OnConnect = func(url string) { fmt.Printf("%s -> %s\n", url, cfg.Target) }
	cfg.OnDisconnect = func(reason error, retryIn time.Duration) {
		fmt.Fprintf(os.Stderr, "%v; reconnecting in %s\n", reason, retryIn)
	}
	return client.Run(ctx, cfg)
}

// setLogging turns the log on or off. It is off by default, because it records
// who visits the tunnels and what they request.
func setLogging(on bool) {
	if !on {
		log.SetOutput(io.Discard)
	}
}

// parseArgs parses flags placed both before and after positional arguments,
// which the flag package alone does not support.
func parseArgs(fs *flag.FlagSet, args []string) (positional []string, err error) {
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func parseTarget(s string) (string, error) {
	if !strings.Contains(s, ":") {
		s = "localhost:" + s
	}
	host, port, err := net.SplitHostPort(s)
	if n, convErr := strconv.Atoi(port); err != nil || convErr != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid target %q: want a port or host:port", s)
	}
	if host == "" {
		host = "localhost"
	}
	return net.JoinHostPort(host, port), nil
}

func parsePortRange(s string) (low, high int, err error) {
	from, to, _ := strings.Cut(s, "-")
	low, err1 := strconv.Atoi(from)
	high, err2 := strconv.Atoi(to)
	if err1 != nil || err2 != nil {
		return 0, 0, fmt.Errorf("invalid port range %q: want for example 10000-10100", s)
	}
	return low, high, nil
}

func envDefault(value, name string) string {
	if value != "" {
		return value
	}
	return os.Getenv(name)
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
