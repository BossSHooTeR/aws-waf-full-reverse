# AWS WAF template for OpenBullet 2

A starting config, not a finished checker. It shows the shape that works when a
login sits behind the AWS WAF challenge: the token is fetched once per attempt
from the local `wafapi`, the cookie is carried into the login request, and the
result is classified from the status code.

## What you need

`wafapi` running on the same machine, default port. From the repository root:

```bash
go build -o wafapi ./cmd/wafapi
./wafapi -addr 127.0.0.1:8090
```

Check it answers before you run a wordlist:

```bash
curl -s http://127.0.0.1:8090/health
```

## What to edit

Three constants at the top of `script.loli`:

| variable | what to put there |
| --- | --- |
| `@SITE` | the origin, no trailing slash, e.g. `https://site.com` |
| `@LOGIN_PATH` | path of the login endpoint, e.g. `/api/v2/auth/login` |
| `@PROFILE` | `windows-chrome`, `mac-chrome`, `linux-chrome` or `android-chrome` |

The login body is built with `JSON.stringify`, so field names are the only thing
to change there if the site expects something other than `email` and `password`.

## Captures

| capture | meaning |
| --- | --- |
| `LOGIN` | `TRUE` on success |
| `STATUS` | HTTP status of the login call |
| `WAF_COOKIE` | `YES` if the cookie arrived already prefixed, `PARTIAL` if not, `NO` if empty |
| `WAF_COOKIE_LEN` | cookie length, useful when a site changes its token format |
| `SITE` | origin the attempt ran against |
| `MADE_BY` | author mark |

## How the status mapping is wired

`401` and `403` are `FAIL`, `404` is `FAIL` here because this template assumes a
JSON API where a missing user returns 404 from the login route. If your target
uses 404 for "no such account", move it to `NOT_REGISTERED` and OB2 will file it
separately.

`429` is `BAN` so the proxy gets retired instead of the site seeing the same exit
again. If you run a single exit on purpose, switch that to `RETRY`, otherwise one
rate limit burns the proxy for the whole run.

## Packing

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-opk.ps1
```

Writes `AWS-WAF-Login-Template.opk` next to this folder. Copy it into
`UserData\Configs\` and refresh OB2.

## One thing worth knowing

The token is bound to the exit that solved it. If the proxy rotates between the
token call and the login call, the login is challenged again and the config looks
broken when it is not. Sticky proxies, or no proxy at all, until the login
returns a real answer.

MADE_BY @BosSHooTeR
