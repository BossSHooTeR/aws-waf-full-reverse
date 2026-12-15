# Reference inputs

Two files, both fixtures. They exist so the page shape and the verify shape live
in one place, in the exact nesting a distribution returns, instead of being
spread across string literals in tests.

| file | what it is |
| --- | --- |
| `sample_page.html` | a protected page with `gokuProps`, `awsWafCookieDomainList` and a token-host `challenge.js` |
| `captured_verify.json` | a redacted `/verify` body showing the exact field names and nesting |

The challenge input in these files is a demo value, not a live token.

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
the context and the extracted challenge URL. `waf/payload_test.go` reads
`captured_verify.json` and proves the body still fits `verifyPayload`. If AWS
changes either shape, one of those two tests is the first thing that fails.
