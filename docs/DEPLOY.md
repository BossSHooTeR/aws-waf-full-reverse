# Deploy

The API is a single static binary with no runtime dependencies. Nothing here
needs a database, a browser or a JavaScript engine.

- [1. Build](#1-build)
- [2. Docker](#2-docker)
- [3. Compose](#3-compose)
- [4. systemd](#4-systemd)
- [5. Reverse proxy](#5-reverse-proxy)
- [6. Sizing](#6-sizing)
- [7. Proxies](#7-proxies)
- [8. Operating notes](#8-operating-notes)
- [9. Release builds](#9-release-builds)

---

## 1. Build

```bash
go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o wafapi ./cmd/wafapi
go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o wafcli ./cmd/wafcli
```

Both binaries are self-contained. `CGO_ENABLED=0` works and is what the release
workflow uses:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X main.version=1.0.0" -o dist/wafapi-linux-amd64 ./cmd/wafapi
```

The library is also importable:

```go
import "github.com/BossSHooTeR/aws-waf-full-reverse/waf"

solver, err := waf.NewSolver(waf.Options{
    Profile: "windows-chrome",
    Proxy:   "user:pass@1.2.3.4:8080",
    Rounds:  2,
})
res, err := solver.Solve(ctx, "https://example.com/login")
```

`solver` is not safe for concurrent use; build one per solve or use `waf.Pool`.

## 2. Docker

```bash
docker build -t aws-waf-full-reverse:1.0.0 .
docker run --rm -p 127.0.0.1:8090:8090 \
  -e WAF_API_KEY=change-me \
  -e WAF_PROXY='user:pass@1.2.3.4:8080' \
  aws-waf-full-reverse:1.0.0
```

The image is a two-stage build: `golang:1.22-alpine` compiles, `alpine:3.20`
runs. It runs as the unprivileged `app` user (uid 10001), listens on
`0.0.0.0:8090` inside the container, and carries an `HEALTHCHECK` against
`/health`.

Build arguments:

| arg | default | notes |
| --- | --- | --- |
| `VERSION` | `dev` | stamped into `-X main.version` |

## 3. Compose

```bash
cp config/config.example.json config/config.json   # optional, see below
docker compose up -d --build
curl -s http://127.0.0.1:8090/health
```

`docker-compose.yml` declares one service, a read-only root filesystem, a small
`/tmp` tmpfs and the environment from the shell or a `.env` file beside the
compose file. There is no volume because there is no state: a restart drops the
token pool, which costs one solve per host.

The `config/config.example.json` file is a reference for callers that want to
keep a list of pages, not something the server reads. The server is configured
by flags and environment only, so there is no config parser to get wrong.

## 4. systemd

```ini
[Unit]
Description=aws-waf-full-reverse API
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=waf
Group=waf
ExecStart=/opt/aws-waf-full-reverse/wafapi \
  -addr 127.0.0.1:8090 \
  -api-key ${WAF_API_KEY} \
  -timeout 25s \
  -rounds 2 \
  -pool-ttl 5m \
  -max-inflight 32
EnvironmentFile=/etc/aws-waf-full-reverse/env
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/log/aws-waf-full-reverse

[Install]
WantedBy=multi-user.target
```

`/etc/aws-waf-full-reverse/env`:

```
WAF_API_KEY=change-me
WAF_PROXY=user:pass@1.2.3.4:8080
```

Do not put the proxy in the unit file: it ends up in `systemctl cat` output and
in the journal on failure.

## 5. Reverse proxy

The API has no TLS of its own. Terminate TLS in front of it and keep the bind on
loopback.

nginx:

```nginx
location /waf/ {
    proxy_pass         http://127.0.0.1:8090/;
    proxy_set_header   Host $host;
    proxy_set_header   X-Real-IP $remote_addr;
    proxy_read_timeout 90s;
    client_max_body_size 1m;
}
```

Caddy:

```
waf.example.net {
    reverse_proxy 127.0.0.1:8090
}
```

Keep `proxy_read_timeout` above `WAF_TIMEOUT` plus the queue budget. A solve
that hits the 30 s limiter wait plus a 25 s request is a 55 s worst case.

## 6. Sizing

Per solve, steady state:

| cost | note |
| --- | --- |
| CPU | dominated by the PoW; SHA256 at difficulty 8 is microseconds |
| memory | scrypt with `N=128, r=8` holds 128 KiB per worker; four workers = 512 KiB |
| network | page + inputs + verify, typically under 200 KiB |
| wall time | 0.9–2.5 s against a healthy token host, mostly RTT |

The scrypt cap exists because `N=32768` is 32 MiB **per worker**. Four workers
is 128 MiB for one solve. Do not raise the worker cap without raising the
container memory limit to match.

Concurrency:

- `WAF_MAX_INFLIGHT` bounds solves, not requests. A request waiting for a slot
  holds a connection for up to 30 s.
- The token pool means `n` requests to one host collapse to one solve. Size the
  limiter for **distinct hosts**, not for request rate.
- One instance handles hundreds of requests per second for a handful of hosts.
  It handles tens of solves per second, which is the number that matters.

## 7. Proxies

- Use **sticky** sessions. The page, inputs and verify legs share one exit or
  the token host rejects the inputs token.
- Keep the proxy for the protected request identical to the one that solved.
  A token solved on `1.2.3.4` and used from `5.6.7.8` is a coin flip.
- `socks5://` is supported through `golang.org/x/net/proxy`; HTTP and HTTPS
  proxies use the standard transport.
- Do not log proxy URLs. The pool hashes credentials into the cache key for
  this reason; keep them out of flags and unit files too.

## 8. Operating notes

- `/health` is unauthenticated on purpose so a probe does not need the key. It
  exposes counters only, no tokens.
- `Cache-Control: no-store` is set on every response. Put a CDN in front and it
  will ignore that; do not cache `/solve`.
- A restart drops the pool. If that matters, solve once per host at startup
  with a warm-up loop rather than persisting tokens to disk.
- Log lines include the host and the error, never the token. If you add logging,
  keep it that way.
- Versions are stamped at link time. `wafcli -version` and the `/health`
  `version` field are the same value.

## 9. Release builds

`.github/workflows/release.yml` builds on a `v*` tag:

| target | file |
| --- | --- |
| linux/amd64 | `wafapi-linux-amd64`, `wafcli-linux-amd64` |
| linux/arm64 | `wafapi-linux-arm64`, `wafcli-linux-arm64` |
| darwin/amd64 | `wafapi-darwin-amd64`, `wafcli-darwin-amd64` |
| darwin/arm64 | `wafapi-darwin-arm64`, `wafcli-darwin-arm64` |
| windows/amd64 | `wafapi-windows-amd64.exe`, `wafcli-windows-amd64.exe` |

Every archive is accompanied by `SHA256SUMS.txt`. Verify before running:

```bash
sha256sum -c SHA256SUMS.txt
```

---

[@BossSHooTeR](https://t.me/BossSHooTeR) &middot; [MarocainsCracking](https://t.me/MarocainsCracking)
