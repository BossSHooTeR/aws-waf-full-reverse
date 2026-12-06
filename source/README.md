# Reference inputs

These files are fixtures, not configuration. They exist so the tests and anyone
auditing a capture have the exact shapes in one place.

| file | what it is |
| --- | --- |
| `sample_page.html` | a protected page with `gokuProps`, `awsWafCookieDomainList` and a token-host `challenge.js` |
| `sample_inputs_sha256.json` | a `/inputs` response for the SHA-256 variant |
| `sample_inputs_scrypt.json` | a `/inputs` response for the HashcashScrypt variant |
| `sample_inputs_bandwidth.json` | a `/inputs` response for the NetworkBandwidth variant |
| `captured_verify.json` | a redacted `/verify` body showing the exact field names and nesting |

The challenge input in these files is a demo value, not a live token. Every
field name, type and nesting level matches what a real distribution returns.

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

`waf/discover_test.go` parses `sample_page.html` and asserts the key, the nonce,
the context and the extracted challenge URL. If AWS changes the page shape, that
test is the first thing that fails.
