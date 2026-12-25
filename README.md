# tunnel

Expose a local service to the internet through your own server. A small self-hosted
alternative to ngrok: one Go binary that is both the server and the client.

```
visitor ──► server (public address) ══ one connection ══► client (your machine) ──► localhost:3000
```

- HTTP tunnels on subdomains, including WebSocket and streaming responses
- TCP tunnels for anything else: databases, SSH, game servers
- The client reconnects by itself and keeps the same address
- No logs by default; `--log` turns them on for the server or the client

## Install

Binaries for macOS, Linux and Windows are on the
[releases page](https://github.com/yorikim/tunnel/releases/latest). For example, for a
Mac with Apple silicon:

```sh
curl -fsSL https://github.com/yorikim/tunnel/releases/latest/download/tunnel_darwin_arm64.tar.gz | tar xz tunnel
```

Other archives: `tunnel_darwin_amd64.tar.gz`, `tunnel_linux_amd64.tar.gz`,
`tunnel_linux_arm64.tar.gz`, `tunnel_windows_amd64.zip`.

To build from source, run `go build -o tunnel .`

## Try it locally

```sh
export TUNNEL_TOKEN=dev

./tunnel server                       # terminal 1
./tunnel http 3000 --subdomain demo   # terminal 2
```

Your service on port 3000 is now at <http://demo.localhost:8080>.

## Run it on a server

You need a machine with a public IP and two DNS records pointing to it:
`tunnel.example.com` and `*.tunnel.example.com`.

Generate a token once with `openssl rand -hex 32`, then start the server:

```sh
export TUNNEL_TOKEN=<token>
./tunnel server \
  --url https://tunnel.example.com \
  --http :443 \
  --acme-dir /var/lib/tunnel
```

Open ports 80 and 443, the control port 7000 and, for TCP tunnels, ports 10000-10100 in
the firewall.

### Certificates

With `--acme-dir` the server gets a separate Let's Encrypt certificate for every
subdomain and renews it by itself. Using the flag means that you agree to the
[Let's Encrypt terms](https://letsencrypt.org/repository/). Good to know:

- The first visit to a new subdomain takes several seconds, while its certificate is
  being issued.
- Let's Encrypt limits new certificates to 50 a week for `example.com` with all its
  subdomains. The server stops at 25, so that tunnels cannot block your other sites.
  Prefer permanent names (`--subdomain`) to random ones: a known name reuses its
  certificate.
- Every issued certificate is listed in public logs, so subdomain names are not secret.

To use your own wildcard certificate instead, replace `--acme-dir` with
`--tls-cert fullchain.pem --tls-key privkey.pem`, and restart the server after every
renewal: the files are read only at startup.

If something does not work, add `--log`: certificate errors and refused clients are
reported only there.

## Use the client

```sh
export TUNNEL_SERVER=tunnel.example.com:7000
export TUNNEL_TOKEN=<token>

tunnel http 3000 --tls                          # random subdomain
tunnel http 3000 --tls --subdomain demo         # https://demo.tunnel.example.com
tunnel http 192.168.0.5:80 --tls                # another machine in your network
tunnel tcp 5432 --tls --port 10032              # tcp://tunnel.example.com:10032
```

If a dev server such as Vite rejects the unfamiliar host name, add `--rewrite-host`.

All flags: `tunnel server -h`, `tunnel http -h`, `tunnel tcp -h`.

## Security

- **A tunnel address is public.** Anyone who knows it can reach your service, so the
  service itself must require a login if it needs one.
- One token is shared by all clients, and whoever has it can open tunnels.
- Without `--tls` the token and all traffic travel unencrypted between client and
  server. Prefer `TUNNEL_TOKEN` to `--token`, which is visible in the process list.

## Development

```sh
go test -race ./...
```

| Path | Contents |
| --- | --- |
| `main.go` | command line |
| `internal/proto` | handshake, multiplexer settings, stream copying |
| `internal/server` | public listeners, routing, registry of taken addresses |
| `internal/client` | connection to the server, forwarding to the local service |
