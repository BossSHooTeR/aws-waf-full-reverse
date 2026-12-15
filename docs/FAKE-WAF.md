# The fake WAF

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

`waf/solver_test.go` contains a small AWS WAF impersonator. It is not a mock in
the "returns a canned string" sense. It decrypts the envelope the solver sends,
checks the CRC against the bytes it decrypted, parses the telemetry, recomputes
the proof of work and only then hands out a token. If any of that is wrong, the
test fails with the reason the verifier rejected the request.

That is deliberate. A test that stubs out the crypto only proves the plumbing
runs. This one proves the client and the server agree on a wire format.

## What it serves

Three paths, one httptest server:

| path | response |
| --- | --- |
| `/login` | block page with `window.gokuProps`, a cookie domain list, and a `challenge.js` script tag pointing at the challenge mount |
| `/__challenge_test/.../inputs` | `challenge.input`, `challenge_type`, `difficulty` and, for scrypt, `memory` |
| `/__challenge_test/.../verify` | JSON verify for the hash and scrypt modes |
| `/__challenge_test/.../mp_verify` | multipart verify for the bandwidth mode |

The mount path is fixed at `/__challenge_test/0123456789abcdef/0123456789abcdef`
so tests can assert on discovery output without a wildcard.

## What it checks, in order

1. `client=browser` on the inputs query, and an `Origin` header equal to the
   server URL on both the inputs and the verify legs.
2. Exactly one signal, named `Zoey`, with a non-empty `Present` value.
3. The envelope opens with the suite key. A tampered tag or a wrong key fails
   here with `open signal:`.
4. The checksum inside the plaintext matches the `checksum` field the client
   sent, and that value matches a fresh CRC32 of the JSON body.
5. The telemetry has the profile's user agent, a location pointing at the page
   it came from, `webDriver` false, 256 canvas histogram bins, and one entry per
   collector in the signal's own metric map.
6. The payload carries `len(collectors)+8+3` metrics: the base table, eight
   timing entries added before verify, and three added after the token.
7. The PoW answer actually satisfies the difficulty. SHA256 is checked as leading
   zero bits of the digest; scrypt is checked by recomputing with `N=2`,
   `r=scryptR`, `p=scryptP` and comparing leading zero bits.
8. `goku_props` is present and still contains the opaque context string from the
   page, byte for byte.

Difficulty is kept low on purpose. `6` for SHA256 and the cookie mode, `4` for
scrypt, `1` for bandwidth. The point is that the answer verifies, not that the
test burns a second of CPU proving it.

## The four modes

| mode | what it exercises |
| --- | --- |
| `sha256` | the normal path, JSON verify, token in the body |
| `cookie` | empty body, token only in `Set-Cookie`, which is the header-scoped distribution shape |
| `scrypt` | memory-hard PoW, `N` from the challenge (`memory` in the inputs response) |
| `bandwidth` | multipart verify, `solution_data` as 1 KiB of base64, metadata without a `solution` field |

`TestSolveEndToEnd` runs all four and asserts the token, the domain, the profile,
the round count, the attempt count and what `existing_token` carried on the
second round, which must be the first token.

## The retry test is separate on purpose

`TestSolveRetriesOnRetryableStatus` runs its own handler, answers `429` on the
first verify, and then checks two things: the solve succeeds on the second
attempt, and **the two request bodies differ**.

That last assertion is the important one. The checksum covers the exact JSON, so
a retry that resends the previous body is rejected for the same reason the first
attempt was. A retry has to rebuild the signal and the PoW answer. Without the
body comparison, a resend bug passes every other test in the file.

## Extending it

To cover a new distribution shape, add a mode:

```go
case "my-mode":
    w.difficulty = 3        // in newTestWAF, inside the switch
```

then answer differently in `handle`:

```go
case r.URL.Path == testChallenge+"/inputs":
    fmt.Fprintf(rw, `{"challenge":{"input":%q},"challenge_type":"MyVariant","difficulty":%d}`, testInput, w.difficulty)
```

and branch in `verifyJSON` or `verifyMultipart` for whatever the response looks
like. If the variant returns its token in a header, add the header in
`issueToken` and mirror it in `parseToken` plus `tokenFromSetCookie`, which is
where the client reads tokens from.

Two rules for anything added here:

- **Assert the negative.** Every check in `openSignal` fails the request with a
  message naming the field and the value. Keep that. A test that only checks the
  happy path cannot tell a protocol bug from a working solve.
- **Never call the network.** `newTestWAF` uses `httptest`, and `Options.HTTPClient`
  is wired to `w.server.Client()`. A test that reaches the internet is a flaky
  test and a rate limit waiting to happen.

## Fixtures

`source/` holds the two captures the tests read: a block page and a verify body.
They are synthesised with demo values, not scraped from a live site, so the
repository carries no tokens, no host names and no vendor code.

`TestParseGoku`, `TestParseCookieDomains` and `TestFindChallengeRef` read the
page, and `TestCapturedVerifyFixture` reads the verify body. A shape change shows
up as a fixture failure rather than a production surprise. The three `/inputs`
variants are covered inline in `TestParseInputsVariants`, because they differ by
two fields and do not earn a file each.

## Running just this file

```bash
go test ./waf/ -run 'TestSolve' -v
go test ./waf/ -run 'TestSolveEndToEnd' -count=1
```

The whole `waf` package takes about thirteen seconds, most of it in the KDF
tests that deliberately use higher costs than this harness does.

---

[@BossSHooTeR](https://t.me/BossSHooTeR) &middot; [MarocainsCracking](https://t.me/MarocainsCracking)
