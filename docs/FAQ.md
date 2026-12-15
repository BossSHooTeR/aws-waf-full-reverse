# FAQ

Answers to the things that actually come up. The short version lives in the
README; this is the long one.

## The challenge itself

**What is AWS WAF Bot Control doing to my request?**

A protected response can come back as a JavaScript challenge instead of the page.
The script fingerprints the client, does a small proof of work, and posts the
result to a token endpoint. The endpoint hands back the `aws-waf-token` cookie.
Requests that carry a valid cookie go through untouched. The challenge is a toll
booth: it wants the browser to demonstrate that it is a browser, and it does not
care about the content of the request.

**Is this a full reverse of `challenge.js`?**

Of every part that produces a token, yes: discovery, `gokuProps`, the inputs
handshake, the telemetry document, the CRC32/AES-GCM envelope, all three
proof-of-work variants, both verify endpoints and the token round trip. The
script itself is obfuscated and gets rebuilt periodically. The protocol underneath
does not move much, which is why the solver is built against the protocol instead
of against one obfuscator build. Reverse the protocol once and you survive a
dozen `challenge.js` releases. Reverse one build and you are back in the debugger
next Tuesday.

**Why Go?**

Because the job is one HTTP conversation plus a little CPU, and Go gives you a
static binary, AES-GCM and SHA-256 in the standard library, a decent client with a
cookie jar, and a race detector for the pool. Nothing here wants a runtime or a
browser.

**Does it spoof the TLS or HTTP/2 fingerprint?**

No, and this is the honest limitation. Requests go out over Go's `crypto/tls` and
`net/http`, so JA3/JA4 and the HTTP/2 settings frame look like Go, not Chrome. The
token flow is plain HTTP and does not require a browser handshake, so this does
not break the solve. But an edge that gates on the transport fingerprint before it
ever shows you the challenge will notice. If you are up against one of those, put
a browser-grade terminating proxy in front. The solver only needs the page, inputs
and verify legs to reach the token host.

**Is the AES key hardcoded?**

There is a built-in fallback (`DefaultKeyHex`) for distributions that do not put
a key in `gokuProps`. The page always wins when it has one. If AWS rotates the
fallback, older distributions stop solving and the pinned vector in
`waf/crypto_test.go` is where you will see it first.

## The signal

**Why does the fingerprint have to look like a browser?**

Because the token host scores it. A correct CRC and a correct GCM tag only prove
the payload arrived intact. They say nothing about the client. The canvas
histogram, GPU renderer string, plugin list, screen geometry and capability flags
get checked for internal consistency, and random values in those fields are worse
than boring constants. Random is self-contradictory: a mobile GPU in an eight-core
Mac profile, a 30-bit screen with a Windows UA. A constant that matches the rest
of the profile is at least coherent.

**What is the `Zoey` signal?**

The name on the one signal entry that carries the sealed telemetry. Fixed string,
not a person, not derived from anything. Its value object has exactly one key and
that key is capitalised: `Present`.

**Why is `Present` capitalised?**

Because `challenge.js` writes it that way. `present` is a different property, and
the verifier ignores it. It looks like a typo. It is not one.

**Why two verify rounds?**

The real page runs two. Some distributions only issue the final token when the
first comes back as `existing_token`. The default matches the page. Sites that do
not need it solve fine with `-rounds 1`, at half the time.

**Does a retry reuse the inputs token?**

It does. The signal and the PoW answer have to be rebuilt because the checksum
covers the exact JSON bytes, but the challenge token from `/inputs` survives. An
accepted verify consumes it; a rejected one leaves it usable. A new round (as
opposed to a retry) fetches a fresh one.

## Proof of work

**Which one will I get?**

Whatever `challenge_type` says. `SHA256` is the common one. `HashcashScrypt`
shows up on higher-risk pages. `NetworkBandwidth` is a minority. All three are
implemented and an unknown name is reported instead of guessed.

**`NetworkBandwidth` at difficulty 5 is 10 MiB. Really?**

Yes. That variant exists to make the client spend upload bandwidth, so the answer
is base64 zero bytes of the requested length, posted as multipart. There is no
smaller correct answer. At difficulty 5 you are uploading ten mebibytes per solve,
which is exactly why the higher difficulties are rare.

**Why cap scrypt at four workers?**

Each worker holds `N * 128 * r` bytes while it runs. At `N=32768, r=8` that is
32 MiB per worker, 128 MiB for one solve at four. More workers is more RAM, not
more speed. scrypt is memory-bound, so the extra goroutines mostly queue on the
same memory bandwidth.

## Tokens and caching

**The cache key has a proxy hash in it. Why?**

So two exits never share a token. Tokens are bound to the client that solved them
and sharing across exits is a coin flip at best. Hashing keeps credentials out of
logs and heap dumps.

**Can I use the token from a different IP?**

Sometimes it works. Do not rely on it. Solve and request through the same exit,
with the same user agent, and you will not have to find out.

## When it breaks

**Discovery says `no_challenge`.**

Three usual causes. The page is not actually protected and there is nothing to
solve. The WAF blocked the page fetch with a 403 block page, so you are reading a
block page and not the real one. Or the challenge URL is assembled by a bundle
behind auth and the ten-script scan never reached it. Pass `-chal` with the token
host URL and skip discovery.

**`upstream_status 400` on verify.**

Usually a distribution that rejects the `existing_token` round, or a payload field
the verifier did not like. Try `-rounds 1`. If that works, the site does not do
two rounds.

**`upstream_status 403` on the page fetch.**

The exit was blocked before the challenge ever appeared. Different proxy, or a
different profile. Not a solver bug: the token host never saw the request.

**Do I need the page at all?**

Only for `gokuProps`, the challenge URL and the cookie domain list. If you have
all three, `challengeUrl` plus `domain` skips discovery entirely. `gokuProps` still
matters though. Without it you get the default key and a random nonce, which older
distributions accept and newer ones may not.

**What happens when AWS changes the challenge?**

Key rotation is picked up from the page. New algorithm names come back as
`unsupported_pow` with the exact string, so adding it to the table in `waf/pow.go`
is a lookup and not a guess. An envelope change breaks the pinned vectors
immediately, which is what you want: a test failure, not a stream of tokens that
only fail in the field.

## Operational

**Is there a rate limiter?**

A concurrency limiter (`WAF_MAX_INFLIGHT`) and negative caching, not a rate
limiter. Put rate limiting in front if you need it. Hammering one site from one
exit is the fastest way to lose the exit, and no solver fixes a burned IP.

**Does this bypass CAPTCHA?**

No. AWS WAF's challenge is not a CAPTCHA. If a site serves one after the
challenge, that is a separate layer and outside what this does.

**Where do I report a broken distribution?**

Open an issue with the `challenge_type` string, the region, and the status plus a
body snippet from the failing leg. Redact the token and the page URL. Errors
already carry the first 200 bytes of the upstream body for exactly this.

**Commercial use?**

BSD-3-Clause, so the license says what the license says. The site you point it at
has its own terms, and AWS WAF is Amazon's product. Research and authorised
testing.

**Will a repo like this get taken down?**

It can. Not usually for the code, and almost never for the reason people assume.
The mechanics, the realistic triggers and the process are written out in
[docs/TAKEDOWN.md](TAKEDOWN.md), including the one command that makes losing it
a minor annoyance instead of a lost week.

## Notes from the build

Things that cost more time than they should have, kept here so the next person
does not repeat them.

The scrypt call had its arguments in the wrong order for a while. `scrypt.Key`
takes `N, r, p, keyLen`, and with `N` and `keyLen` swapped you still get a nonce
that satisfies the leading-zero-bit check, so the solution looks fine and the
verifier rejects it. The vector in `waf/pow_test.go` exists because of that.

The nonce policy was also wrong at first. The page's `iv` is tempting to reuse
since it is right there in `gokuProps`, but `challenge.js` generates a fresh nonce
per seal and only the key comes from the page. Reusing the page IV works often
enough to look correct and then fails intermittently, which is the worst kind of
bug. `-iv goku` is still there for research, but `auto` means random.

And a smaller one: retries have to rebuild the sealed signal, not resend the same
body. The checksum covers the exact JSON, so a resend is rejected for the same
reason the first attempt was. `TestSolveRetriesOnRetryableStatus` fails if anyone
optimises that back into a resend.

---

Made by [@BossSHooTeR](https://t.me/BossSHooTeR). Channel: [MarocainsCracking](https://t.me/MarocainsCracking).
