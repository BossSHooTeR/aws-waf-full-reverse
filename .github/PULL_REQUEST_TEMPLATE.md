## What changed

<!-- One paragraph. What moved, and why. -->

## Why

<!-- The bug, the capture, or the protocol change that forced it. -->

## Checks

- [ ] `gofmt -l .` prints nothing
- [ ] `go vet ./...` clean
- [ ] `go test ./...` passes
- [ ] `go test -race ./...` passes, if goroutines or the pool were touched
- [ ] Pinned vectors in `waf/crypto_test.go` / `waf/pow_test.go` still pass
- [ ] No proxy credentials, tokens, real host names or captures in the diff
- [ ] Docs updated if behaviour, flags or env vars changed

## Notes for the reviewer

<!-- Anything load-bearing that a reader of the diff would miss. -->
