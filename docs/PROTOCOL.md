# Protocol

This is the wire format, field by field. Everything here was read out of
`challenge.js` distributions and confirmed against the Go implementation and the
Node vectors in `waf/crypto_test.go` and `waf/pow_test.go`.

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

- [1. Discovery](#1-discovery)
- [2. gokuProps](#2-gokuprops)
- [3. Inputs](#3-inputs)
- [4. The signal](#4-the-signal)
- [5. The checksum](#5-the-checksum)
- [6. The AES envelope](#6-the-aes-envelope)
- [7. Proof of work](#7-proof-of-work)
- [8. Verify](#8-verify)
- [9. mp_verify](#9-mp_verify)
- [10. The token](#10-the-token)
- [11. Reference vectors](#11-reference-vectors)

---

## 1. Discovery

A protected page contains one of three challenge references.

**Token host.** Current distributions:

```
https://<dist>.<region>.token.awswaf.com/<a>/<b>/<c>/challenge.js
```

`<dist>` is a 12 hex digit distribution id, `<region>` is `eu-central-1`,
`us-east-1` and so on, and `<a> <b> <c>` are 12, 12 and 12 hex digits. The base
is everything before `/challenge.js`.

**SDK host.** Older and embedded distributions:

```
https://<dist>.<region>.sdk.awswaf.com/<a>/<b>/challenge.js
```

**Same-origin mount.** When the page proxies the challenge itself:

```
/__challenge_<id>/<hash>/<hash>
```

The first two forms are preferred. A same-origin mount means the challenge
endpoints share the page host, so `sec-fetch-site` becomes `same-origin` and the
cookie domain defaults to the page hostname.

`window.awsWafCookieDomainList` is a JSON array, usually one entry with a leading
dot:

```js
window.awsWafCookieDomainList = [".example.com"];
```

The first entry is the domain the token is scoped to. It is not always the page
host: a page on `shop.example.com` behind a parent-domain cookie lists
`.example.com`.

## 2. gokuProps

```js
window.gokuProps = {
  "key": "6f71a512b1e035eaab53d8be73120d3f…",
  "iv": "00112233445566778899aabb",
  "context": "eyJ2ZXJzaW9uIjoiMi40LjAiLCJ…",
  "rnd": "a8f3c1",
  "challenge": "…"
};
```

| field | type | role |
| --- | --- | --- |
| `key` | hex, 64 chars | AES-256 key for this distribution |
| `iv` | hex or base64, 8..16 bytes | page nonce; used only under the `goku` IV policy |
| `context` | base64 | opaque distribution context, echoed back |
| everything else | any | echoed back untouched |

The object is parsed with a string-aware brace scan because `context` can carry
braces inside its strings. The **raw bytes** are what goes into the verify
payload. Fields are only parsed to choose the key, so a field added by AWS
tomorrow survives the trip without a code change.

When `key` is absent or not a valid AES length, the built-in default is used and
a warning is logged. The nonce is random per seal, exactly as `challenge.js`
does it; `gokuProps.iv` is ignored unless the `goku` IV policy is selected
explicitly. Reusing a page-supplied nonce across solves would make every
envelope from a distribution share one GCM nonce, which no browser does.

## 3. Inputs

```
GET <challenge>/inputs?client=browser
```

```json
{
  "challenge": {"input": "…"},
  "challenge_type": "SHA256",
  "difficulty": 8,
  "memory": 128
}
```

| field | notes |
| --- | --- |
| `challenge.input` | token that goes back in the verify payload and the PoW hash |
| `challenge_type` | algorithm name; missing means `SHA256` |
| `difficulty` | leading zero bits for SHA256/scrypt; size class for bandwidth |
| `memory` | scrypt `N`; ignored by the other two |

Very old distributions put a bare string in `challenge`. Both shapes are
accepted. A retry stays inside the round, so it reuses the inputs token and
rebuilds the signal and the PoW answer around it. That is safe because the token
is only consumed by an accepted verify; a rejected attempt leaves it usable. A
new round fetches new inputs.

Known `challenge_type` values:

| value | algorithm | endpoint |
| --- | --- | --- |
| `SHA256` | SHA-256 hashcash | `verify` |
| `HashcashScrypt` | scrypt, memory-hard | `verify` |
| `NetworkBandwidth` | byte-length answer | `mp_verify` |
| `h7b0c470f0cfe3a80a9e26526ad185f484f6817d0832712a4a37a908786a6a67f` | SHA-256 | `verify` |
| `h72f957df656e80ba55f5d8ce2e8c7ccb59687dba3bfb273d54b08a261b2f3002` | scrypt | `verify` |
| `ha9faaffd31b4d5ede2a2e19d2d7fd525f66fee61911511960dcbb52d3c48ce25` | bandwidth | `mp_verify` |

The `h…` names are obfuscated identifiers used on newer distributions in place
of the friendly labels. Anything not in the table fails with
`ErrUnsupportedPoW`.

## 4. The signal

The signal is one JSON document. Field order is not significant to the parser,
but the checksum covers the exact bytes, so the Go struct order is kept stable to
make captured blobs diffable.

```json
{
  "metrics": {"fp2": 1, "browser": 0, "capabilities": 5, "…": 0},
  "start": 1730000000000,
  "flashVersion": null,
  "plugins": [{"name": "PDF Viewer", "str": "PDF Viewer "}],
  "dupedPlugins": "…",
  "screenInfo": "1920-1080-1080-24-*-*-*",
  "referrer": "",
  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) …",
  "location": "https://example.com/login/",
  "webDriver": false,
  "capabilities": {"css": {"textShadow": 1, "…": 1}, "js": {"audio": true, "touch": false, "…": true}, "elapsed": 5},
  "gpu": {"vendor": "Google Inc. (NVIDIA Corporation)", "model": "ANGLE (…)", "extensions": ["…"]},
  "dnt": null,
  "math": {"tan": "-1.4214488238747245", "sin": "0.8178819121159085", "cos": "-0.5753861119575491"},
  "automation": {"wd": {"properties": {"document": [], "window": [], "navigator": []}}, "phantom": {"properties": {"window": []}}},
  "stealth": {"t1": 0, "t2": 0, "i": 1, "mte": 0, "mtd": false},
  "crypto": {"crypto": 1, "subtle": 1, "encrypt": true, "…": true},
  "canvas": {"hash": 734192047, "emailHash": null, "histogramBins": [14469, 36, "…"]},
  "formDetected": false,
  "numForms": 0,
  "numFormElements": 0,
  "be": {"si": false},
  "end": 1730000000001,
  "errors": [],
  "version": "2.4.0",
  "id": "6f1c9d2a-…-c4b7"
}
```

Key rules:

- `location` is the page URL **with a trailing slash** and no fragment.
- `webDriver` is always `false`. `automation` blocks are present and empty; a
  missing block is a signal of its own.
- `canvas.histogramBins` always has 256 entries. The shape is the challenge's
  1080p probe with magnitude-appropriate jitter, never a flat or random array.
- `gpu` is one coherent entry: `vendor`, renderer string and extension list all
  belong to the same backend. The profile selects it; it is not shuffled.
- `capabilities.js.touch` follows the profile. A desktop profile that reports
  touch is a contradiction the scorer can see.
- `metrics` is the floored collector map; the same values appear as an ordered
  array in the verify payload (see below).

### The metrics array

The payload carries a flat array, not the map. IDs and units:

| id | source | unit |
| --- | --- | --- |
| `2` | `num1` startup cost | `2` |
| `100` | `fp2` | `2` |
| `101` | `browser` | `2` |
| `102` | `capabilities` | `2` |
| `103` | `gpu` | `2` |
| `104` | `dnt` | `2` |
| `105` | `math` | `2` |
| `106` | `screen` | `2` |
| `107` | `navigator` | `2` |
| `108` | `auto` | `2` |
| `undefined` | `stealth` | `2` |
| `110` | `subtle` | `2` |
| `111` | `canvas` | `2` |
| `112` | `formdetector` | `2` |
| `undefined` | `be` | `2` |
| `3` | `num2` | `2` |
| `7` | existing token flag, `0` or `1` | `4` |
| `1` | `num3` aggregate | `2` |
| `4` | `num4` | `2` |
| `5` | `num5` | `2` |
| `6` | `num6` aggregate | `2` |
| `8` | constant `1` | `4` |

Three trailing entries are appended after the collectors run:

| name | unit | range |
| --- | --- | --- |
| `SignalAcquisitionTime` | `Milliseconds` | 50..150 |
| `InputsApiLatency` | `Milliseconds` | 100..300 |
| `ChallengeExpiredRetryBucket` | `2` | `1` |

`num3` is the sum of every collector plus `num1`, `num2` and a fixed-scale term,
`num6` is `num3 + num4 + num5`. They are computed from the same sample so the
arithmetic is consistent; clamped independent randoms are a classic tell.

## 5. The checksum

`CRC32` (IEEE, the `crc32.ChecksumIEEE` polynomial) over the exact JSON bytes,
rendered as **uppercase, zero-padded hex**:

```
D80941D1
```

The plaintext that gets encrypted is:

```
<checksum>#<json>
```

Vector:

```
json      {"hello":"world"}
checksum  D80941D1
plaintext D80941D1#{"hello":"world"}
```

The checksum is repeated **outside** the encrypted blob in the verify payload.
The verifier decrypts, splits on the first `#`, and compares both copies.

## 6. The AES envelope

AES-256-GCM, no additional data.

```
key    = hex(gokuProps.key)         or the built-in default
nonce  = 12 random bytes            (or gokuProps.iv under the goku policy)
plain  = "<CRC32>#<signal json>"
ct,tag = GCM.Seal(plain)
wire   = base64(iv) "::" hex(tag) "::" hex(ct)
```

- `base64` is standard, padded (`StdEncoding`), not URL-safe.
- `tag` is the 16-byte GCM tag, lowercase hex.
- `ct` is the ciphertext without the tag, lowercase hex.
- The two `::` separators are literal. A parser that splits on the last `::`
  instead of the first will still work, but the reference splits left to right.
- A 12-byte nonce uses the standard GCM path. An 8-byte nonce from an old
  distribution uses `NewGCMWithNonceSize`, which is why the suite accepts
  8..16 byte IVs.

`Suite.Open` reverses this for audits and for the offline test WAF.

## 7. Proof of work

Let `input` be `challenge.input`, `sum` the checksum from §5, and `nonce` the
decimal answer. All three variants hash or derive from:

```
input + sum + nonce
```

### SHA256

```
digest = SHA256(input + sum + nonce)
accept if leadingZeroBits(digest) >= difficulty
```

`leadingZeroBits` counts zero bits from the most significant bit of byte zero.
Difficulty 8 means the first byte is `0x00`.

The answer is the decimal nonce, as a string. Any nonce that satisfies the test
is valid; there is no requirement for the smallest one. The Go solver walks the
counter space from several goroutines and cancels the rest on the first hit.

### HashcashScrypt

```
key = scrypt(
    password = input + sum + nonce,
    salt     = sum,
    N        = memory from inputs,
    r        = 8,
    p        = 1,
    keyLen   = 16,
)
accept if leadingZeroBits(key) >= difficulty
```

- `N` must be a power of two in `2..32768`.
- The digest is **16 bytes**, not 32. Difficulty is capped at 128.
- The argument order matters: `scrypt.Key(password, salt, N, r, p, keyLen)`. A
  swapped N/keyLen produces a plausible-looking answer that never verifies. That
  exact bug is why there is a pinned Node vector in `waf/pow_test.go`.
- Four workers maximum: each one holds `N*128*r` bytes.

### NetworkBandwidth

The answer is not a hash. It is a base64 string of zero bytes whose length is
selected by the difficulty:

| difficulty | bytes | base64 length |
| --- | --- | --- |
| 1 | 1 024 | 1 368 |
| 2 | 10 240 | 13 668 |
| 3 | 102 400 | 136 536 |
| 4 | 1 048 576 | 1 398 104 |
| 5 | 10 485 760 | 13 981 040 |
| other | 1 024 | 1 368 |

The answer goes in the multipart `solution_data` field, not the JSON body. The
point of the variant is that the client has to upload the bytes, so compressing
or skipping them defeats it.

## 8. Verify

```
POST <challenge>/verify
content-type: text/plain;charset=UTF-8
```

Body:

```json
{
  "challenge": {"input": "…"},
  "solution": "16",
  "signals": [{"name": "Zoey", "value": {"Present": "<envelope>"}}],
  "checksum": "D80941D1",
  "existing_token": "…",
  "client": "Browser",
  "domain": "example.com",
  "metrics": [{"name": "2", "value": 1.7, "unit": "2"}],
  "goku_props": {"key": "…", "iv": "…", "context": "…"}
}
```

| field | notes |
| --- | --- |
| `challenge` | the `challenge` object from inputs, untouched |
| `solution` | the PoW answer, as a string |
| `signals` | exactly one entry, name `Zoey`, key `Present` with a capital P |
| `checksum` | duplicate of the checksum inside the envelope |
| `existing_token` | previous token on round 2+; absent or `null` on round 1 |
| `client` | literal `Browser` |
| `domain` | cookie domain from discovery, no leading dot |
| `metrics` | ordered array from §4 |
| `goku_props` | raw object from the page, omitted when the page had none |

Rules that cost a solve if broken:

- `Present` is capitalised. `present` is a different field and is ignored.
- `signals` has exactly one element. An empty array is rejected.
- `goku_props` is the raw bytes, not a re-marshalled struct. Re-marshalling
  reorders keys and drops unknown fields; both are visible to the verifier.
- The body is sent as `text/plain`, not `application/json`. The token host is
  picky about the content type.
- `existing_token` is a pointer in the Go struct so it can be absent on round 1
  and present on round 2. It is not an empty string.

Headers on both legs:

```
accept: */*
accept-language: en-US,en;q=0.9
cache-control: no-cache
ect: 4g
origin: <page origin>
pragma: no-cache
priority: u=1, i
referer: <page url>
sec-ch-ua: "Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"
sec-ch-ua-mobile: ?0
sec-ch-ua-platform: "Windows"
sec-fetch-dest: empty
sec-fetch-mode: cors
sec-fetch-site: cross-site | same-origin
user-agent: <profile UA>
```

`origin` stays at the **page** origin even when the challenge is hosted on
`token.awswaf.com`. That is what the browser does, and the verifier checks it.

## 9. mp_verify

```
POST <challenge>/mp_verify
content-type: multipart/form-data; boundary=----WebKitFormBoundary<16 chars>
```

Two fields:

| field | value |
| --- | --- |
| `solution_data` | base64 zero bytes from §7 |
| `solution_metadata` | the JSON metadata object |

The metadata is the JSON payload with two changes:

```json
{
  "challenge": {"input": "…"},
  "solution": null,
  "signals": [{"name": "Zoey", "value": {"Present": "<envelope>"}}],
  "checksum": "D80941D1",
  "existing_token": null,
  "client": "Browser",
  "domain": "example.com",
  "metrics": [{"name": "2", "value": 1.7, "unit": "2"}],
  "goku_props": {"key": "…", "iv": "…", "context": "…"}
}
```

`solution` and `existing_token` are `null` because the answer lives in the other
part. `metrics` is the same ordered array as the JSON leg, and `goku_props` is
present only when the page carried it. The boundary carries the `----WebKitFormBoundary` prefix because the
multipart writer is the standard one and that is the prefix Chrome uses; a
non-browser prefix is a gratuitous difference.

## 10. The token

Success is either:

```json
{"token": "6f1c9d2a…"}
```

or a `Set-Cookie` for `aws-waf-token` on the cookie domain. Both are checked.
The value is opaque; do not parse it, do not re-encode it, do not shorten it.

Cookie form:

```
aws-waf-token=<value>; Domain=.example.com; Path=/; Secure; SameSite=Lax
```

Send the cookie on the protected request with the same user agent and the same
exit. The token is bound to the client that solved it.

## 11. Reference vectors

Every vector here is asserted in the test suite. They were generated with Node
`crypto` and are independent of the Go implementation.

**CRC32**

```
input  {"hello":"world"}
crc32  D80941D1
```

**AES-256-GCM envelope**

```
key       6f71a512b1e035eaab53d8be73120d3fb68a0ca346b9560aab3e5cdf753d5e98
nonce     00112233445566778899aabb
plaintext D80941D1#{"hello":"world"}
envelope  ABEiM0RVZneImaq7::e01202e62df128e727df29a26580da39::10e2afb691037be6201a754f7b782df6968b1510d229b7e7939d
```

**SHA256 PoW**

```
input      offline-challenge
sum        0123ABCD
difficulty 8
nonce      16
```

**Scrypt PoW**

```
input      offline-challenge
sum        0123ABCD
difficulty 8
N          2
nonce      155
```

The scrypt vector is the one that catches argument-order bugs: with `N` and
`keyLen` swapped, `nonce=230` also meets difficulty 8, so a naive
"it verifies" test would pass while the wire format is wrong.

---

[@BossSHooTeR](https://t.me/BossSHooTeR) &middot; [MarocainsCracking](https://t.me/MarocainsCracking)
