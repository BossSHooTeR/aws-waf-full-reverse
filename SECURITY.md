# Security

## Scope

This is a client-side research tool for a protocol, not a service. The attack
surface worth thinking about is the API binary, because that is the part people
expose to a network.

What matters there:

- `wafapi` binds `127.0.0.1:8090` by default. If you change the bind address,
  set `WAF_API_KEY` in the same breath. `/solve` makes outbound requests, so an
  open instance is an open proxy.
- The proxy credentials in a `/solve` body are passed to the transport and never
  logged. The pool key hashes them so they stay out of heap dumps and cache keys.
  They are still in the request body in transit, so terminate TLS in front.
- Upstream response bodies are echoed into errors, truncated to 200 bytes. That
  is deliberate for debugging. On a shared instance, treat those errors as
  containing page content.
- The limiter is a concurrency cap, not authentication. It stops one caller from
  exhausting memory; it does not distinguish callers.

## Parsing

The envelope parser (`waf/crypto.go: Open`), the inputs parser and the
`gokuProps` scanner are the only places hostile bytes reach real code. All three
have fuzz targets (`waf/fuzz_test.go`) and all three run a short fuzz window in
CI. The AES-GCM path authenticates before it returns plaintext, so a tampered
envelope fails closed rather than producing garbage.

If you find a panic, a memory growth issue or an unbounded allocation reachable
from those three functions, that is a real report.

## Reporting

Open a private advisory on GitHub, or message [@BossSHooTeR](https://t.me/BossSHooTeR)
directly on Telegram. Include the input bytes or the fixture and the exact
command. Please do not open a public issue for a parser bug before there is a fix.

No bounty. Credit in the release notes if you want it.

## Out of scope

Bugs in AWS WAF itself. Do not test against Amazon infrastructure. Rate limits
you hit on a third-party site, and the consequences of ignoring them, are not
solver vulnerabilities.

Channel: [MarocainsCracking](https://t.me/MarocainsCracking).
