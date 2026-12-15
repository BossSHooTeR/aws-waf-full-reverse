# Usage

Everything in this document is the behaviour of the code in `waf/`, `api/` and
`cmd/`. Where a shortcut exists, the long way is documented too so a failing
solve can be taken apart one leg at a time.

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

- [1. The flow](#1-the-flow)
- [2. API endpoints](#2-api-endpoints)
- [3. The solve request](#3-the-solve-request)
- [4. The solve response](#4-the-solve-response)
- [5. Error codes](#5-error-codes)
- [6. Retries and rounds](#6-retries-and-rounds)
- [7. The token pool](#7-the-token-pool)
- [8. CLI reference](#8-cli-reference)
- [9. Tuning](#9-tuning)

---

## 1. The flow

A solve is four legs through one HTTP client, one cookie jar and one exit:

```
GET  <page>                                  -> gokuProps, challenge URL, cookie domains
GET  <challenge>/inputs?client=browser       -> challenge token, type, difficulty, memory
POST <challenge>/verify   |  /mp_verify      -> token or 4xx
```

The client is built once per solver. The cookie jar is shared by all legs, so a
`aws-waf-token` set on the page host is visible when the verify response omits
the body token, and cookies set on the token host are carried between the inputs
and verify calls.

No leg uses a proxy unless one was configured. When one is configured, every leg
uses it. Solving on one exit and sending the protected request from another is
the most common cause of a token that verifies and is then rejected.

### Discovery

The page is fetched with the navigation header set from the selected profile.
`window.gokuProps` is read with a string-aware balanced-brace scan, because
`context` is a long base64 value that can contain braces. The raw object is kept
byte for byte and sent back on verify; parsed fields are only used to pick the
key and nonce.

The challenge URL is the first match of:

1. `https://<dist>.<region>.token.awswaf.com/<a>/<b>/<c>`
2. `https://<dist>.<region>.sdk.awswaf.com/<a>/<b>/challenge.js`
3. `/__challenge_<id>/<hash>/<hash>` (same-origin mount)

If the document contains none, up to ten same-origin scripts are fetched and
scanned. This is what catches single-page apps that build the URL from a bundle.
Any `/challenge.js` suffix, query string and fragment is stripped, because the
`inputs` and `verify` endpoints hang off the base.

`window.awsWafCookieDomainList` is read when present. The first entry becomes the
`domain` field of the verify payload. When the challenge is same-origin and the
list is absent, the page hostname is used.

## 2. API endpoints

`cmd/wafapi` listens on `WAF_ADDR` (default `127.0.0.1:8090`).

| method | path | auth | response |
| --- | --- | --- | --- |
| `GET` | `/` | no | HTML form |
| `GET` | `/health` | no | status counters |
| `GET` | `/devices` | no | profile list |
| `GET` | `/solve` | `x-api-key` when set | full result |
| `POST` | `/solve` | `x-api-key` when set | full result |
| `GET` | `/token` | `x-api-key` when set | token + cookie |
| `POST` | `/token` | `x-api-key` when set | token + cookie |

Every response carries `X-Powered-By: @BossSHooTeR`, `Cache-Control: no-store`
and `Server: wafapi`.

`GET` puts the request in the query string, so it is convenient from a shell:

```bash
curl -s 'http://127.0.0.1:8090/solve?url=https://example.com/login&profile=mac-chrome'
```

Query aliases: `url` or `target`, `chal` or `challengeUrl`.

`/token` returns only what a cookie consumer needs:

```json
{
  "success": true,
  "author": "@BossSHooTeR",
  "token": "6f1c9d2a…",
  "cookie": "aws-waf-token=6f1c9d2a…",
  "cached": false,
  "elapsedMs": 1840,
  "reload": true
}
```

`/health`:

```json
{
  "status": "ok",
  "author": "@BossSHooTeR",
  "version": "1.0.0",
  "uptimeSec": 812,
  "poolSize": 14,
  "solves": 203,
  "cached": 188,
  "failures": 1
}
```

`/devices` returns every profile, including the rendered `screenInfo` string:

```json
{
  "author": "@BossSHooTeR",
  "profiles": [
    {
      "tag": "windows-chrome",
      "name": "Windows 10 x64, Chrome 128",
      "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) …",
      "platform": "Windows",
      "screen": {"width": 1920, "height": 1080, "availHeight": 1080, "depth": 24},
      "screenInfo": "1920-1080-1080-24-*-*-*"
    }
  ]
}
```

## 3. The solve request

```json
{
  "url": "https://example.com/login",
  "proxy": "user:pass@1.2.3.4:8080",
  "profile": "windows-chrome",
  "rounds": 2,
  "challengeUrl": "",
  "domain": ""
}
```

| field | required | default | notes |
| --- | --- | --- | --- |
| `url` | yes | | absolute `http(s)` URL, no credentials in it |
| `proxy` | no | `WAF_PROXY` | any accepted proxy shape, see below |
| `profile` | no | `windows-chrome` | one of `/devices` |
| `rounds` | no | `WAF_ROUNDS` | `1..4`, out-of-range falls back to the default |
| `challengeUrl` | no | discovered | skips discovery when set |
| `domain` | no | cookie list | overrides the payload `domain` |

### Proxy shapes

```
1.2.3.4:8080
1.2.3.4:8080:user:pass
user:pass@1.2.3.4:8080
http://user:pass@1.2.3.4:8080
https://user:pass@1.2.3.4:8443
socks5://user:pass@1.2.3.4:1080
```

IPv6 literals have to be URL form (`http://[2001:db8::1]:8080`), because the
colon-separated compact form is ambiguous. An unsupported scheme is a startup
error, not a silent direct connection.

A sticky session is required. The page, inputs and verify legs have to leave the
same IP, or the token host rejects the inputs token on arrival.

## 4. The solve response

```json
{
  "success": true,
  "author": "@BossSHooTeR",
  "token": "6f1c9d2a…",
  "cookie": "aws-waf-token=6f1c9d2a…",
  "domain": "example.com",
  "profile": "windows-chrome",
  "challengeUrl": "https://abc123.eu-central-1.token.awswaf.com/abc123/def456/0123",
  "rounds": 2,
  "attempts": 2,
  "elapsedMs": 1840,
  "cached": false
}
```

- `rounds` is the number of completed verify rounds. The default is 2.
- `attempts` is the number of verify POSTs, including retries. `attempts >
  rounds` means at least one retry fired.
- `elapsedMs` covers the whole solve, including discovery, not just verify.
- `cached` is `true` when the pool returned an existing token. A cached response
  does not mean the token was just checked; it means it is inside its TTL.

The token is what goes in the cookie. Send it with the user agent of the same
profile:

```
Cookie: aws-waf-token=6f1c9d2a…c4b7
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) … Chrome/128.0.0.0 …
```

## 5. Error codes

```json
{
  "success": false,
  "author": "@BossSHooTeR",
  "error": "waf: verify returned status 403: {\"message\":\"Forbidden\"}",
  "code": "upstream_status"
}
```

| code | HTTP | raised by | what to do |
| --- | --- | --- | --- |
| `bad_request` | 400 | URL, profile, body, rounds | fix the request |
| `unauthorized` | 401 | `x-api-key` | send the key |
| `no_challenge` | 422 | discovery | the page is not protected, or the WAF blocked the page fetch |
| `unsupported_pow` | 422 | inputs | new algorithm; report it with the `challenge_type` string |
| `no_token` | 502 | verify | verify answered 2xx but had no token in body or jar |
| `upstream_status` | 502 | page, inputs, verify | a non-retryable status, usually 403 |
| `busy` | 503 | limiter | every solver slot was taken for 30 s |
| `timeout` | 504 | request context | raise `WAF_TIMEOUT` or cut rounds |
| `cancelled` | 408 | client hang-up | nothing to do |
| `solve_failed` | 500 | anything else | read the message |

`upstream_status` carries the first 200 bytes of the upstream body. That snippet
is the fastest way to tell a WAF block page (`403`, HTML challenge) from a
misconfigured proxy (`407`, `502`) from an expired inputs token (`400`).

## 6. Retries and rounds

A **round** is one inputs fetch plus the verify attempts that follow. The default
is two rounds. Round one returns `token-1`; round two sends it as
`existing_token` and returns the final token. This mirrors the page's own
behaviour and is required by distributions that only issue the second token with
a valid first one.

A **retry** is an extra verify POST inside the same round after a retryable
status: `400`, `408`, `425`, `429`, `500`, `502`, `503`, `504`. The payload is
rebuilt each time (new nonce, new telemetry, new PoW answer) because the
checksum covers the exact JSON and the inputs token is single use on some
distributions. Backoff is `1.5s`, `3s`, `6s`, capped at three extra attempts by
default (`-retries 3`, `MaxRetries` in the library). `-retries -1` disables
retries and fails on the first non-2xx, which is what the offline tests use to
keep the suite fast.

A `200`, `201` or `202` without a token is retried too; some edges answer an
empty body while the token is only in `Set-Cookie`.

## 7. The token pool

The pool is keyed by `host | profile | hash(proxy) | domain`. Proxy credentials
are hashed, never stored in the key, so a log line or a dump does not leak them.

- A live entry is returned immediately (`cached: true`).
- A concurrent call for the same key joins the in-flight solve instead of
  starting a second one. This matters when a crawler fires a hundred requests at
  the same page at once.
- A failure is cached for 30 seconds (`negativeTTL`), so a dead site costs one
  timeout, not one per request.
- Entries are evicted oldest-first once the pool is over its bound (8192).
- `Invalidate(key)` drops an entry after the site rejects a token with `403`.

TTL defaults to five minutes (`WAF_POOL_TTL`). AWS tokens are valid for hours,
but five minutes keeps the pool from handing out a token that expired between
the solve and the request. Raise it if the site's TTL is known to be longer.

## 8. CLI reference

```
wafcli -url <page> [flags]
```

| flag | default | meaning |
| --- | --- | --- |
| `-url` | | protected page URL |
| `-proxy` | `$WAF_PROXY` | proxy in any accepted shape |
| `-profile` | `windows-chrome` | device profile |
| `-chal` | | challenge base URL, skips discovery |
| `-domain` | | cookie domain override |
| `-rounds` | `2` | verify rounds |
| `-retries` | `3` | extra verify attempts on retryable statuses, `-1` disables |
| `-workers` | auto | PoW goroutines |
| `-timeout` | `25s` | per-request timeout |
| `-iv` | `auto` | nonce policy: `auto`/`random` = random per seal, `goku` = page iv |
| `-json` | off | print the whole result |
| `-out` | | write the token to a file, mode `0600` |
| `-quiet` | off | no stderr progress |
| `-devices` | off | print profiles and exit |
| `-version` | off | print version and exit |

Examples:

```bash
# Minimal
wafcli -url https://example.com/login

# Through a sticky residential exit, write the cookie value to a file
wafcli -url https://example.com/login \
       -proxy 'user:pass@gate.example.net:8080' \
       -profile mac-chrome -out token.txt

# Skip discovery when the token host is already known
wafcli -url https://example.com/login \
       -chal 'https://abc123.eu-central-1.token.awswaf.com/abc123/def456/0123'

# Full result as JSON
wafcli -url https://example.com/login -json | jq .token
```

## 9. Tuning

| symptom | first lever | why |
| --- | --- | --- |
| `no_challenge` on a page that clearly has one | `-chal` | the page is a SPA and the bundle is behind auth |
| `upstream_status 403` on the page fetch | proxy, profile | the exit or the UA was blocked before the challenge |
| `upstream_status 400` on verify | `-rounds 1` | a distribution that rejects the `existing_token` round |
| `unsupported_pow` | file an issue | new `challenge_type`; do not guess the answer |
| scrypt solve takes seconds | `-workers 4` | scrypt is memory-bound; four workers is the cap by design |
| many solves of the same host | raise `WAF_POOL_TTL` | the pool is doing its job, the TTL is too short |
| `busy` under load | raise `WAF_MAX_INFLIGHT` | the limiter, not the site, is the bottleneck |

For the bandwidth algorithm, difficulty 5 means a 10 MiB answer. That is the
protocol, not a bug. The payload is generated, not stored, and goes out as
multipart.

---

[@BossSHooTeR](https://t.me/BossSHooTeR) &middot; [MarocainsCracking](https://t.me/MarocainsCracking)
