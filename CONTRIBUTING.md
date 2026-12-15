# Contributing

Issues and pull requests are welcome. It is one person maintaining this between
other work, so the practical answer is: keep changes small, keep the tests green,
and explain the why in the commit body.

## Before you open a PR

```bash
gofmt -l .        # must print nothing
go vet ./...
go test ./...
```

That is the same gate CI runs, minus the race pass and the fuzz smoke. Run `make
race` too if you touched `waf/pool.go`, `api/server.go` or anything goroutine
shaped.

## What is most useful

A capture that fails. If a site returns `unsupported_pow`, or verify rejects a
payload this solver produced, the useful artifact is the failing leg's status and
body with the token redacted, plus the `challenge_type` string and region. A
debugging session starts from a capture, not from a description.

Protocol drift. If AWS adds a field to `gokuProps`, the signal or the verify body,
the right change is a struct field plus a vector in the test suite, and the
`source/` fixture updated to match. Unknown fields are already echoed through, so
most additions need no code.

Better profiles. A new device profile means a coherent set: user agent,
`sec-ch-ua`, platform, screen, plugin list and GPU renderer that would plausibly
exist on one machine. An incoherent profile is worse than none. Attach the
`GET /devices` row.

## What gets pushed back

Anything that adds a dependency without a hard reason. The module currently has
two, both `golang.org/x`. A third one needs to replace code that is actually
wrong, not code that is merely long.

Anything that makes the test suite touch the network. The suite is offline on
purpose; a live test is a flaky test and a rate limit waiting to happen.

## Style

`gofmt` decides formatting. Beyond that: comments explain why, not what. Errors
wrap with `%w` and a `waf: ` prefix in the library, since callers match on them.
Parse defensively, fail closed, and never trust a length field before validating
it.

If a behaviour is pinned by a vector, say so in the comment and point at the test.
Future you will want to know whether a constant is load-bearing or decorative.

## Commits

Subject line in the imperative, under 72 characters. Body explains what moved and
what breaks if it moves back. Squash on merge, no merge commits.

## Contact

[@BossSHooTeR](https://t.me/BossSHooTeR) on Telegram, or open an issue.
Channel: [MarocainsCracking](https://t.me/MarocainsCracking).
