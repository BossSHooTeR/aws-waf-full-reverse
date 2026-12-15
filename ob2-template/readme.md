# AWS WAF template for OpenBullet 2

Four blocks. Ask the local solver for the cookie, keep the cookie, send the
request. Nothing else in it.

## What it does

`solve` on the local API returns JSON that contains `"cookie":"aws-waf-token=..."`.
The `Parse` block cuts that value out with a left delimiter and a right
delimiter, so no JSON mode and no script. The last request carries it.

## What you change

`@site` at the top is the only value you have to type. No `https://`, no slash.

```text
value = $"example.com"
```

The solver URL is `127.0.0.1:8787`. If you run `wafapi` with its defaults it
listens on `8090`, so change the port or start it with `-addr 127.0.0.1:8787`.

## Ports and profile

The solve call sends `profile: windows-chrome`. `mac-chrome`, `linux-chrome` and
`android-chrome` are the other three. Pick the one that matches the browser
profile on the request below it, otherwise the fingerprint and the user agent
disagree and the cookie can come back refused.

## The cookie hop

`solve` runs with `SET USEPROXY FALSE` because the solver is on your machine. The
target request runs with `SET USEPROXY TRUE` so OB2's proxy applies normally.

The token is bound to the exit that solved it. If the proxy rotates between the
two calls, the site challenges the second one again and it looks like the config
is broken. Sticky proxies, or none at all, while you test.

MADE_BY @BossSHooTeR
