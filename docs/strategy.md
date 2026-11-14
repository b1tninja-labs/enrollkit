# Strategy

The completeness matrix is [../ROADMAP.md](../ROADMAP.md). This document is *why* the rows
are ordered the way they are, and the rules that order has to respect.

## The constitution

1. **The core is the specification implementation.** `enrollkit/` holds codecs, state machines
   and the vocabulary of enrollkit. New core code appears when a document defines the
   behaviour, or when an ordering rule with no document earns an explicit convention label.
2. **Sans-IO before sockets.** Anything decidable from data plus a clock is implemented
   without touching a socket, so every timeout, retry and rollover is testable without
   sleeping or networking.
3. **Dependency-free by default.** An exception needs a sentence in README.md explaining why
   the rule was broken, and a floor with no ceiling.
4. **Positioning is correctness and legibility, not throughput.** The incumbents in this
   corner are usually stale, untyped, or welded to a product. This is the implementation that
   says how it knows what it claims.
5. **Every answer carries its provenance.** Verified or cached, which document, refused or
   believed. An answer without provenance is a guess with a confident type.

## The three tiers

| Tier | Home | Contents | Rule |
|---|---|---|---|
| Core | `enrollkit/` | codecs, state machines, policy objects | RFC-cited or convention-labelled |
| Apps | `enrollkit/apps/` | reusable assemblies that compose core | no new protocol surface |
| Examples | `examples/` | one runnable script per use case | configures; never restates logic |

## Interface grammar

One engine, three drives, never parallel implementations:

- **await** -- the native asyncio surface.
- **blocking** -- a facade owning a private loop, so a call from inside a caller's running
  loop works instead of deadlocking.
- **callback** -- plain callables, no third-party promise type.

## Signature verification goes through sigwire

`enrollkit.signature` checks signature-based CMP protection (RFC 9810 sec. 5.1.3.3) through
`sigwire[verify]`, a sibling dependency. The standard library has no RSA, ECDSA or EdDSA, and
`cryptography` alone would leave this project holding its own algorithm policy table (which RSA
sizes, which curves, which hashes) beside the one sigwire already keeps for signeddata and the other
verifiers, so two libraries would disagree about what a "valid" signature is. Signing uses
`cryptography` private keys directly, which sigwire does not do (it is verify-only by design).
Trust in the signing certificate is not decided here; the caller passes a callable (pkix is the
library for it).

## Naming

One string everywhere: the distribution, the import and the console script. A name that
means one thing in the installer, in `import` and on `PATH` is the only arrangement that
cannot surprise anyone, and it is also why this project does not sit one edit away from a
project that already exists.
