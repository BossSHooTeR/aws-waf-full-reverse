# Changelog

Versions follow `vMAJOR.MINOR.PATCH` tags. Anything that changes the wire format
is a minor bump at least, because a change there invalidates cached tokens and
pinned vectors.

## v1.0.0

First tagged release. The library, the API and the CLI are all in this tag, and
all three are covered by the offline suite.

**Protocol**

- Discovery for both challenge layouts: same-origin mount and external token
  host, with a script scan fallback for bundles that build the URL at run time.
- `gokuProps` parsing that survives braces and quotes inside string values, and
  echoes the raw object back into the verify payload.
- Inputs parsing for `SHA256`, `HashcashScrypt`, `NetworkBandwidth` and their
  long `h…` aliases.
- Signal document with every field `challenge.js` sends: metrics, plugins,
  screen geometry, capabilities, GPU, math, automation, canvas histogram.
- CRC32 over the exact JSON, then AES-256-GCM, then
  `base64(iv)::hex(tag)::hex(ct)`.
- Verify over JSON, and over multipart for the bandwidth variant.
- Token read from the response body and from the cookie jar, with the second
  round sending `existing_token`.

**Behaviour**

- Random 12-byte nonce per seal by default, because that is what the page does.
  `-iv goku` reuses the page nonce and is documented as a research escape hatch.
- Retries on `400`, `408`, `425`, `429`, `500`, `502`, `503`, `504` with 1.5s
  exponential backoff, rebuilding the sealed signal each attempt.
- Token pool with single-flight, TTL cache, short negative cache and a bounded
  entry count, keyed on host, profile and a hash of the proxy.
- Four device profiles, each internally consistent.

**Surfaces**

- `cmd/wafapi`: `/`, `/health`, `/devices`, `/solve`, `/token`, optional
  `x-api-key`, concurrency limiter, JSON errors with stable codes.
- `cmd/wafcli`: single solve, JSON output, token to file, profile listing.
- `waf`: the library, importable without any of the above.

**Quality**

- Offline `httptest` WAF covering all four solve modes, retries and cookie-only
  verify.
- Node-generated crypto and PoW vectors pinned in the test suite.
- Fuzz targets for the envelope parser, the inputs parser and the `gokuProps`
  scanner.
- Benchmarks for seal, open, signal build, SHA256 PoW, multipart and pool hits.
- `gofmt`, `vet`, `test`, `-race`, fuzz smoke and benchmarks in CI.
