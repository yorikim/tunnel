# tunnel

Expose a local service to the internet through your own server. A small self-hosted
alternative to ngrok: one Go binary that is both the server and the client.

```
visitor ──► server (public address) ══ one connection ══► client (your machine) ──► localhost:3000
```

- HTTP tunnels on subdomains, including WebSocket and streaming responses
- TCP tunnels for anything else: databases, SSH, game servers
- The client reconnects by itself and keeps the same address
- Requests are logged in the client's terminal

## Try it locally

```sh
go build -o tunnel .
export TUNNEL_TOKEN=dev

./tunnel server                       # terminal 1
./tunnel http 3000 --subdomain demo   # terminal 2
```

Your service on port 3000 is now at <http://demo.localhost:8080>.

## Run it on a server

You need a machine with a public IP and two DNS records pointing to it:
`tunnel.example.com` and `*.tunnel.example.com`.

HTTPS needs a certificate for both names. Let's Encrypt issues wildcard certificates
only through a DNS check, for example `certbot certonly --preferred-challenges dns`.

Generate a token once with `openssl rand -hex 32`, then start the server:

```sh
export TUNNEL_TOKEN=<token>
./tunnel server \
  --url https://tunnel.example.com \
  --http :443 \
  --tls-cert fullchain.pem --tls-key privkey.pem
```

Open the public port (443), the control port (7000) and, for TCP tunnels, ports
10000-10100 in the firewall. Restart the server after renewing the certificate: it is
read only at startup.

To build for a Linux server from another system:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/tunnel .
```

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
