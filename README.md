```text
┌──────────────────────────────────────────────────────────────────────────┐
│                                                                          │
│  aws-waf-full-reverse                                                    │
│  The AWS WAF Bot Control challenge, reversed into pure Go.               │
│                                                                          │
│  aws-waf-token    AES-256-GCM    CRC32    SHA256 / scrypt / bandwidth    │
│                                                                          │
│  built by @BosSHooTeR                         t.me/MarocainsCracking     │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
```

[![ci](https://img.shields.io/badge/ci-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)](https://github.com/BosSHooTeR/aws-waf-full-reverse/actions/workflows/ci.yml) [![go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod) [![release](https://img.shields.io/badge/release-v1.0.0-8957e5)](https://github.com/BosSHooTeR/aws-waf-full-reverse/releases) [![licence](https://img.shields.io/badge/licence-BSD--3--Clause-blue)](LICENSE) ![dependencies](https://img.shields.io/badge/dependencies-2-brightgreen)

A pure Go client for the AWS WAF bot-control challenge. Hand it a protected page
and it hands back the `aws-waf-token` value that page would have earned in a
browser, without a browser being involved.

**Built by [@BosSHooTeR](https://t.me/BosSHooTeR).** Releases and new reverses are
posted to [MarocainsCracking](https://t.me/MarocainsCracking).

---

> [!WARNING]
>
> **Read this notice before you run anything.**
>
> This repository takes a commercial anti-bot product apart and documents how it
> works down to the individual byte. That is what a reverse is, and it is the
> whole reason the code is published.
>
> It exists for research and self-education. Run it against hosts you control, or
> hosts whose owner gave you written permission. Every site you point it at has
> its own terms of service, and those terms bind you, not this README.
>
> The authors accept no liability for how the code gets used or what happens
> afterwards.

---

```console
$ wafcli -url https://example.com/login -proxy user:pass@1.2.3.4:8080
6f1c9d2a1b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6
[waf] token 412 chars, domain example.com, profile windows-chrome, 2 round(s), 2 attempt(s), 1840ms
```

## Why it exists

Bot Control is the one AWS WAF product that does not decide anything on the edge.
The edge hands out a block page and a cookie name, and everything after that
happens inside `challenge.js`: a fingerprint of the machine, a proof of work, an
encrypted envelope, and a token host that scores all three. It is a small
distributed system wearing a script tag.

I wanted to know what is actually inside that envelope, and I wanted it in a
language I can debug at 3am without a browser devtools window open. That is the
whole origin story. No product, no service, no dashboard. A library, two
binaries and a test suite that runs without a network.

## The exchange, drawn

```mermaid
flowchart TD
  P["protected page"] -->|"1. GET"| G["gokuProps<br/>key, iv, context"]
  G -->|"2. GET /inputs?client=browser"| A{"challenge_type"}
  A -->|SHA256| S["hashcash, leading zero bits"]
  A -->|HashcashScrypt| C["scrypt, N from inputs"]
  A -->|NetworkBandwidth| B["multipart upload to mp_verify"]
  S --> E["CRC32 over JSON<br/>AES-256-GCM<br/>base64(iv)::hex(tag)::hex(ct)"]
  C --> E
  B --> E
  E -->|"3. POST /verify"| T["aws-waf-token"]
  T -->|"4. request the page again"| P
```

Four legs, one cookie jar, one exit IP. The second round exists because the real
page does it, and some distributions only hand over the final token when they see
`existing_token`.

## What gets computed

| artifact | shape | pinned by |
| --- | --- | --- |
| signal | telemetry JSON, one entry named `Zoey`, key `Present` | `TestBuildSignal`, `TestSolveEndToEnd` |
| checksum | CRC32 of the exact JSON bytes, 8 uppercase hex digits | `TestEncodeChecksumVector` |
| envelope | `base64(iv)::hex(tag)::hex(ct)`, AES-256-GCM | `TestSealMatchesReferenceVector`, vectors from Node |
| nonce | 12 random bytes per seal by default | `TestNewSuiteIVPolicies`, `TestNonceFormat` |
| SHA256 PoW | nonce whose digest has `difficulty` leading zero bits | `TestSHA256Vector`, `TestSHA256SolutionVerifies` |
| scrypt PoW | same, but over scrypt with the challenge's `N` | `TestScryptVector`, `TestScryptSolutionVerifies` |
| metrics | 22 counters before verify, 25 after | `TestBuildMetricsShape`, `TestMetricsTokenFlag` |

The AES key comes from `gokuProps.key` when the page carries it, and falls back
to a built-in default when it does not. A rotation in either direction shows up
as a failing vector rather than a mysterious 400.

## Where it stops

A README that only lists wins is a sales page. These are the edges, and they
matter before anything sits behind traffic.

| limit | detail |
| --- | --- |
| TLS fingerprint | requests leave over Go's `crypto/tls`. JA3, JA4 and the HTTP/2 settings frame look like Go. The challenge flow does not need a browser handshake, but an edge that gates on transport fingerprint will notice before it serves a challenge. Terminate through a browser-grade proxy if that edge matters. |
| no JavaScript | nothing is executed. If a distribution moves part of the challenge into a script this solver has not seen, discovery returns `no_challenge` instead of guessing. |
| CAPTCHA | out of scope. A challenge is not a CAPTCHA, and a page that serves one after the challenge needs a different tool. |
| one exit per solve | not negotiable. Page, inputs and verify are scored as one client. |
| unknown algorithms | reported as `unsupported_pow` with the exact name. No invented answers. |

## Get it running

Go 1.22 or newer, or Docker, or a prebuilt binary.

```bash
git clone https://github.com/BosSHooTeR/aws-waf-full-reverse.git
cd aws-waf-full-reverse
go build -o wafcli ./cmd/wafcli
go build -o wafapi  ./cmd/wafapi
```

Docker:

```bash
docker compose up -d --build
curl -s http://127.0.0.1:8090/health
```

From the [releases page](https://github.com/BosSHooTeR/aws-waf-full-reverse/releases/latest)
you get `wafapi-<os>-<arch>` and `wafcli-<os>-<arch>` for linux and darwin
`amd64`/`arm64`, and windows `amd64`. Static, `CGO_ENABLED=0`, checksums in
`SHA256SUMS.txt`. On macOS and Linux `chmod +x` first, and on macOS also
`xattr -d com.apple.quarantine <file>`.

## Three ways to drive it

**One shot.** Token on stdout, one summary line on stderr, so it composes with a
shell without a parser.

```bash
wafcli -url https://example.com/login -proxy user:pass@1.2.3.4:8080 -quiet
```

**As a service.** `wafapi` answers JSON and keeps the token pool warm between
calls.

```bash
curl -s http://127.0.0.1:8090/solve -H 'content-type: application/json' -d '{
  "url": "https://example.com/login",
  "proxy": "user:pass@1.2.3.4:8080",
  "profile": "windows-chrome"
}'
```

A successful call answers with the token, the domain and the profile it solved
as. A failed one answers with a stable `code` and a readable `error`, and never
with a stack trace.

**Inside your own process.** Import the library when you already own the
transport, the retries or the exit.

```go
solver, err := waf.NewSolver(waf.Options{
	Profile: "windows-chrome",
	Proxy:   "user:pass@1.2.3.4:8080",
	Rounds:  2,
})
res, err := solver.Solve(ctx, "https://example.com/login")
if err != nil {
	log.Fatal(err)
}
fmt.Println("aws-waf-token=" + res.Token)
```

A `Solver` is single-use: build one per solve. For repeated solves of the same
page, wrap it in `waf.NewPool(ttl, negativeTTL, maxEntries)` and call `Do`. That
collapses concurrent solves into one and caches the token on host, profile and a
hash of the proxy.

## Endpoint sheet

| method | path | returns |
| --- | --- | --- |
| `GET` | `/` | small form for manual solves |
| `GET` | `/health` | status, uptime, pool size, counters |
| `GET` | `/devices` | four profiles with rendered `screenInfo` |
| `GET`/`POST` | `/solve` | full result |
| `GET`/`POST` | `/token` | trimmed to `token`, `cookie`, `reload` |

Every response sets `X-Powered-By: @BosSHooTeR`, `Cache-Control: no-store` and
`Server: wafapi`. `GET /solve` accepts the same fields as query parameters that
the POST body takes, which makes browser tabs useful for a quick check.

`POST /solve` body. `url` is the only required field; `challengeUrl` and `domain`
skip discovery when you already know them.

```json
{
  "url": "https://example.com/login",
  "proxy": "user:pass@1.2.3.4:8080",
  "profile": "windows-chrome",
  "challengeUrl": "https://abc123.eu-central-1.token.awswaf.com/abc123/def456/0123",
  "domain": "example.com",
  "rounds": 2
}
```

```json
{
  "success": true,
  "author": "@BosSHooTeR",
  "token": "6f1c9d2a...",
  "cookie": "aws-waf-token=6f1c9d2a...",
  "domain": "example.com",
  "profile": "windows-chrome",
  "challengeUrl": "https://abc123.eu-central-1.token.awswaf.com/abc123/def456/0123",
  "rounds": 2,
  "attempts": 2,
  "elapsedMs": 1840,
  "cached": false
}
```

`attempts` counts verify calls, not rounds. A clean two-round solve reports `2`.
A retry pushes it to `3` and the backoff is visible in `elapsedMs`.

## Flags, env, profiles

CLI:

| flag | default | role |
| --- | --- | --- |
| `-url` | | page to solve |
| `-proxy` | `$WAF_PROXY` | any accepted proxy shape |
| `-profile` | `windows-chrome` | device profile |
| `-chal` | | challenge base URL, skips discovery |
| `-domain` | | cookie domain override |
| `-rounds` | `2` | verify rounds |
| `-retries` | `3` | extra attempts on retryable statuses, `-1` disables |
| `-workers` | auto | PoW goroutines |
| `-timeout` | `25s` | per-request timeout |
| `-iv` | `auto` | nonce policy: `auto`, `random`, `goku` |
| `-json` | off | print the whole result |
| `-out` | | write the token to a file, `0600` |
| `-devices` | off | list profiles and exit |
| `-version` | off | print version and exit |

`wafapi` reads the environment. Flags win over environment, environment wins over
the default.

| name | default |
| --- | --- |
| `WAF_ADDR` | `127.0.0.1:8090` |
| `WAF_API_KEY` | unset, no auth |
| `WAF_PROXY` | unset, direct |
| `WAF_TIMEOUT` | `25s` |
| `WAF_ROUNDS` | `2` |
| `WAF_WORKERS` | `0`, auto |
| `WAF_POOL_TTL` | `5m` |
| `WAF_MAX_INFLIGHT` | `32` |

Profiles:

| tag | machine | screen | GPU |
| --- | --- | --- | --- |
| `windows-chrome` | Windows 10 x64, Chrome 128 | 1920x1080, 24-bit | NVIDIA RTX 5070 |
| `mac-chrome` | macOS 14, Chrome 128 | 1728x1117, 30-bit | Apple M2 |
| `linux-chrome` | Ubuntu 22.04, Chrome 128 | 1920x1080, 24-bit | Intel UHD 620 |
| `android-chrome` | Android 14, Pixel 8, Chrome 128 | 393x873, 24-bit | Adreno 740 |

A profile is one coherent machine. User agent, client hints, screen block,
plugins, WebGL strings and the canvas bucket all move together, and the profile
is chosen once per solve and never mutated after that. A mobile user agent on a
30-bit desktop screen is the fastest way to be read as automation.

## When a solve fails

Errors carry a stable `code`. This table is ordered by how often each one appears
in practice, not alphabetically.

| symptom | cause | move |
| --- | --- | --- |
| `no_challenge` on a page that is protected | the challenge URL is assembled at run time, behind auth or in a bundle | pass `-chal <base>` and skip discovery |
| `403` on the page leg | exit IP was blocked before the challenge appeared | change exit, then retry |
| solve works, next request is challenged anyway | the request after the solve did not use the same profile headers | send the cookie with the same UA and `sec-ch-ua` the solve used |
| verify `400` on round two only | distribution issues the token on round one | `-rounds 1` |
| `upstream_status 403` on verify | page, inputs and verify left through different IPs | sticky session, one exit for the whole solve |
| `no_token` with a 2xx verify | token arrived somewhere new | capture the body and the headers, file a protocol issue |
| `unsupported_pow` | algorithm name the solver does not implement | the message carries the name, paste it in an issue |
| `timeout` on a scrypt site | `N` is memory-heavy by design | raise `-timeout`, drop `-workers` |
| `busy` | inflight limit reached | raise `WAF_MAX_INFLIGHT` |

Remaining codes: `bad_request` 400, `unauthorized` 401, `cancelled` 408,
`solve_failed` 500. Full field-by-field reference in
[docs/USAGE.md](docs/USAGE.md).

One thing worth repeating because it costs people days: **a retry is not a
resend.** The checksum covers the exact JSON, so a retry rebuilds the signal and
the PoW answer from scratch. Only the challenge token from `/inputs` survives a
rejected attempt.

## Numbers from this machine

Windows, 16 threads. `go test ./waf/ -run '^$' -bench . -benchmem`:

```text
BenchmarkSeal-16              61458     23184 ns/op   37952 B/op   18 allocs/op
BenchmarkOpen-16              80184     16369 ns/op   17344 B/op   10 allocs/op
BenchmarkEncodeAndSeal-16     26775     48326 ns/op   43825 B/op   51 allocs/op
BenchmarkBuildSignal-16       34665     31675 ns/op   10566 B/op   71 allocs/op
BenchmarkSolveSHA256-16      184717      5583 ns/op     504 B/op   12 allocs/op
BenchmarkBuildMultipart-16   161010      8974 ns/op   121.79 MB/s   6894 B/op   37 allocs/op
BenchmarkPoolHit-16        43349781      27.97 ns/op       0 B/op    0 allocs/op
```

Read it this way: the crypto is not the cost. A SHA256 solve is 5.6 microseconds,
a pool hit is 28 nanoseconds and allocates nothing. Everything that takes real
time in production is network, or scrypt, and scrypt is memory bandwidth, not
CPU. Four workers at `N=32768` is roughly 128 MiB in flight. More workers do not
go faster; they queue.

Bandwidth is the other one. At difficulty 5 the payload is 10 MiB and there is no
smaller correct answer. The bytes are generated, not stored, and streamed out as
multipart.

## What is tested, and how

The suite never touches the internet. `waf/solver_test.go` stands up a fake WAF
on `httptest` that decrypts the envelope, verifies the CRC, checks the metric
table, recomputes the PoW answer and issues a token, so a broken protocol change
fails locally instead of in production. It covers all four solve modes, the retry
path and the cookie-only verify path.

Pinned vectors come from Node's `crypto` module, not from this implementation, so
they cannot drift along with a bug. `docs/PROTOCOL.md` lists them with the inputs
that produced them.

```bash
gofmt -l .          # silence means formatted
go vet ./...
go test ./...       # ~13s, no network
go test -race ./... # goroutines and the pool

make bench
go test ./waf/ -fuzz=FuzzOpen        # envelope parser
make fuzz FUZZTIME=2m                # all three targets
```

A three second `FuzzOpen` run did 118,561 executions and 31 interesting inputs.
`FuzzParseInputs` and `FuzzParseGoku` cover the two parsers that read untrusted
page content.

CI runs `gofmt`, `vet`, `test`, `-race`, a short fuzz window, a benchmark pass, a
build and a Docker build on every push. `release.yml` builds the five platform
matrix on a `v*` tag.

## Tree

```text
waf/                 the library
  discover.go          page fetch, gokuProps, challenge URL, cookie domains
  client.go            transport, proxy parsing, cookie jar, bounded reads
  headers.go           navigation and CORS header sets
  payload.go           inputs parsing, verify bodies, mp_verify multipart
  crypto.go            AES-256-GCM envelope, CRC32, nonce policy
  pow.go               SHA256, scrypt, bandwidth
  signal.go            telemetry and capabilities
  metrics.go           metric table and timing entries
  profiles.go          device identities
  solver.go            discover, inputs, seal, verify
  pool.go              single-flight token cache
api/                 HTTP front end: routes, auth, limiter, JSON shapes
cmd/wafapi/          API binary
cmd/wafcli/          CLI binary
source/              synthetic fixtures the tests read
config/              example caller config
docs/                usage, protocol, deploy, faq, takedown
.github/workflows/   ci, fuzz smoke, tagged releases
```

## Docs

| file | contents |
| --- | --- |
| [docs/USAGE.md](docs/USAGE.md) | endpoints, every field, error codes, retries, pool, tuning |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | the wire format field by field, with the pinned vectors |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Docker, systemd, reverse proxy, sizing |
| [docs/FAKE-WAF.md](docs/FAKE-WAF.md) | the test harness, and how to extend it |
| [docs/TAKEDOWN.md](docs/TAKEDOWN.md) | what gets a repository like this removed, and how to keep a bundle |
| [docs/FAQ.md](docs/FAQ.md) | longer answers, plus the three bugs that cost the most time |

## Built by

[@BosSHooTeR](https://t.me/BosSHooTeR) on Telegram, for questions, captures and
reports. Releases and new reverses go to
[MarocainsCracking](https://t.me/MarocainsCracking).

If a distribution fails, open an issue with the `challenge_type`, the region, and
the status plus the first 200 bytes of the body. Redact the token and the host.
Errors already carry that snippet for exactly this reason.

## Licence

BSD 3-Clause, see [LICENSE](LICENSE). Third-party modules keep their own terms.
AWS WAF and `challenge.js` belong to Amazon; `source/` is kept for
interoperability research.

Nothing here is affiliated with, endorsed by or sponsored by Amazon, and the name
is used only to say what the code interoperates with.

---

[@BosSHooTeR](https://t.me/BosSHooTeR) &middot; [MarocainsCracking](https://t.me/MarocainsCracking)
