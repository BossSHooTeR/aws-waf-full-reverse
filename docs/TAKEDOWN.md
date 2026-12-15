# If this repository gets taken down

Short answer: it can happen to any repository, and the mechanism that matters is
not the one people usually worry about. This page is the map so a bad afternoon
does not turn into a lost week of work.

I reverse protocol, not law. Everything below is read off GitHub's own published
policy pages and the DMCA process, with the links at the bottom.

## The four ways it actually goes down

**1. Acceptable Use enforcement.** GitHub can disable or remove content at its
own discretion; the policy says so in plain words. The clause that would be used
here is section 5, and it is narrower than people think:

> directly supports unlawful active attack or malware campaigns that are causing
> technical harms, such as using our platform to deliver malicious executables or
> as attack infrastructure, with no implicit or explicit dual-use purpose prior to
> the abuse occurring

Two things in that sentence matter. The harm has to be an *active campaign
causing technical harm*, and the repository loses the carve-out only if there is
*no* dual-use purpose. A protocol write-up with a working client is dual-use by
construction, and it is documented as such in the README, the docs, the LICENSE
and the fixture directory.

**2. Copyright.** The DMCA path is a notice, then a disable. GitHub gives
roughly one business day to remove the named content, and only removes what the
notice names unless the whole repo is claimed. The exposure here is real code:
if a file contains actual `challenge.js` source, or a scraped page with someone's
session in it, that file is the target. This repository does not carry either.
The `source/` fixtures are synthesised with demo values, the implementation is a
reimplementation of the wire format, and field names are not copyrightable.
Protocol facts and constants are not the property of the vendor.

**3. Circumvention claims.** This one is worth understanding because it is the
most likely to be attempted and the least likely to stick. GitHub reviews
circumvention claims with both technical and legal reviewers, requires the
claimant to describe the protection measure and how the project defeats it, errs
on the side of the developer when the claim is unclear, and always contacts the
owner before disabling. Section C of the DMCA policy spells that out.

The statutory hook is a technical measure controlling access to a *copyrighted
work*. A bot-detection challenge does not gate a copyrighted work. It gates a
website. That is the gap a claim would have to close, and it is a wide gap. If
the claim is refused, the repository stays up with no action needed from you.

**4. Trademark.** Easier to file than copyright and easier to answer. Naming a
product in order to describe what you reverse is normal nominative use. What is
not normal is implying endorsement. The README carries a no-affiliation line and
should keep carrying it.

One clause that does *not* apply, though it gets quoted at projects like this
constantly: GitHub forbids software that bypasses checks for product licensing
keys. A WAF challenge is not a licensing check. Different thing.

## What raises the risk, in order

Anyone can report anything. Reports are triaged, not obeyed, so the risk is not
volume of reports but what a reviewer sees when they open the repo.

**Marketing it as a bypass.** A README that sells "undetectable", "bypass any
WAF", "works on every site" reads as a service, and a service is what section 5
describes. A README that documents a protocol reads as research. Same code, two
different conversations with the reviewer.

**Naming targets.** Field reports in an issue thread that name specific
protected sites turn the repo into a target list. Keep issues about the protocol.
Redact the host.

**Shipping turnkey builds for a specific target.** A source release is research.
A zip with a GUI, a site list and a proxy list is a product. The release workflow
here ships the two binaries from this source and nothing site-specific. Keep it
that way.

**Promoting it hard.** Section 10 caps what an account may look like. A repo is
fine as the primary content of an account. A repo plus coordinated starring plus
posting it into forty groups is the pattern that gets accounts closed, and the
reason given is never the code.

**Real abuse.** If someone takes this and hammers a site, the site's owners go
looking for where the tool came from, and they do not read the warning at the
top. That is the origin story of most takedowns in this space.

## If it happens

The sequence, from the policy pages:

1. A notice arrives. Copyright claims get posted publicly (with personal
   information redacted) at `github.com/github/dmca`.
2. If the whole repository is claimed, it is disabled immediately. If only some
   files are named, you get about one business day to remove or change them, and
   you have to tell GitHub you did it.
3. Miss the window and the repository is disabled. GitHub gives exactly one more
   one-business-day window if you ask. After that, it is a counter-notice.
4. A counter-notice goes back to the claimant. If they do not file a court action
   within 10 to 14 days, the content comes back.
5. For policy enforcement rather than copyright, use the appeal form. No court
   action, no waiting period, just a review.

There is also a free legal referral attached to circumvention claims, through
GitHub's Developer Defense Fund. Worth knowing it exists.

## Keeping the work alive

A repository is one copy. Treat the local clone as the master and GitHub as a
mirror, not the other way round.

```bash
# one file, every branch, every tag, restorable anywhere
git bundle create aws-waf-full-reverse-$(git rev-parse --short HEAD).bundle --all

# prove the bundle is good before you trust it
git clone aws-waf-full-reverse-*.bundle /tmp/verify && cd /tmp/verify && go test ./...
```

Mirrors that take a plain git remote and do not care what the code does:

```bash
# Codeberg
git remote add codeberg git@codeberg.org:BossSHooTeR/aws-waf-full-reverse.git
git push codeberg main --tags

# GitLab (import from URL also works, no push needed)
git remote add gitlab git@gitlab.com:BossSHooTeR/aws-waf-full-reverse.git
git push gitlab main --tags
```

Do that push before the repo is popular, not after. Restoring from a bundle into
a fresh host takes about a minute; reconstructing four months of git history from
memory does not.

## What is already in place here

```text
README.md            notice at the top, four paragraphs, not a footnote
docs/USAGE.md        same notice, above the table of contents
docs/PROTOCOL.md     same notice
source/README.md     same notice, above the fixture table
LICENSE              BSD-3-Clause, plain, no weird terms
source/              synthetic fixtures, demo values, no live tokens, no
                     copied vendor code
releases             built from this tree, no site list, no target config
```

Nothing in there stops a determined complaint. All of it makes the first review
go the right way, which is where these things are actually decided.

## References

- Acceptable Use Policies: https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies
- DMCA takedown policy, including circumvention review: https://docs.github.com/en/site-policy/content-removal-policies/dmca-takedown-policy
- Appeal and reinstatement: https://docs.github.com/en/site-policy/acceptable-use-policies/github-appeal-and-reinstatement
- Published notices: https://github.com/github/dmca

---

[@BossSHooTeR](https://t.me/BossSHooTeR) &middot; [MarocainsCracking](https://t.me/MarocainsCracking)
