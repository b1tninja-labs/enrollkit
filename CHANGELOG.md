# Changelog

The format follows Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased

Nothing yet. This repository is a shell: the public surface exists as typed stubs that raise
`NotImplementedError`, and [ROADMAP.md](ROADMAP.md) lists what has to happen first.

### Security

- Round-14 C1 findings 2 to 5: `verify_with_extra_certs` accepts a `trust` callable only when it returns exactly `True` (round 13 let `None` accept); an unknown `protectionAlg` is `ProtectionError`, never `NotImplementedError`; `verify_protection` accepts at most 100,000 PBM or PBMAC1 iterations by default (was 1,000,000); `IrCrExchange` refuses a pollRep `checkAfter` above `max_check_after` (30 days by default) with `ExchangeError`.

### Added

- `messages.parse_header()`, `check_transaction_echo()` and `is_null_dn()`: PKIHeader parsing to RFC 9810 sec. 5.1.1, on asn1core.
- ROADMAP rows for the research findings, and the owner decisions D2, D3 and E1.

### Changed

- `asn1crypto` is no longer a dependency; asn1core replaces it, and `cryptography` stays for primitives only.

## 0.0.0 - 2026-11-05

### Added

- Package skeleton, obligation matrix and CI gates for enrollkit.
- `enrollkit.apps` namespace reserved for composition that is not protocol behaviour.
