# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub Security Advisories on this repository
("Report a vulnerability"). Do not open a public issue for anything that could let a forged or tampered record verify.

## Trust model

- A record is only as trustworthy as the fingerprints you pin. `aegis-verify` never trusts an embedded public key.
- The bundle signature covers the whole canonical body, so any edit to a signed field fails verification. Fields
  outside the signature are listed in [docs/ATTESTATION-FORMAT.md](docs/ATTESTATION-FORMAT.md#what-the-signatures-cover).
- `anchored_at_utc` and `created_at_utc` are the signer's own clock, not third-party timestamps. Pair anchors with
  RFC 3161 or a transparency log if you need independent time.
- The verifier does not prove that the bundle describes a particular commit. Binding subject commit SHAs is a roadmap item.

## Known limitations

- **Unaudited cryptography.** Signatures are verified with RustCrypto's pure-Rust
  [`ml-dsa`](https://crates.io/crates/ml-dsa) (0.1.x) and [`slh-dsa`](https://crates.io/crates/slh-dsa) crates.
  Neither has had an independent audit. Anchor format 3 re-checks Ed25519 with
  [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek) (`verify_strict`). `slh-dsa` is a release candidate and is pinned exactly (`=0.2.0-rc.5`);
  bump it deliberately and re-run the conformance and negative suites.
- **Anchor format 3 cannot detect a forgery under a pinned classical key** (a stolen key, or a CRQC before the
  re-anchor). Re-anchor early, remove compromised keys from the classical pin set, and pass `--anchored-not-after`.
- **Verification is not constant time** with respect to public inputs. Only public data is processed.
- **Stricter than the reference.** Base64 must be canonical (the Python verifier silently drops stray characters),
  JSON with duplicate keys, `NaN`/`Infinity` or lone surrogates is rejected, and a few format fields are checked that
  the Python reference skips. See [docs/ATTESTATION-FORMAT.md](docs/ATTESTATION-FORMAT.md#verifier-strictness-rust-aegis-verify-vs-the-python-reference).
- **Canonical JSON is not RFC 8785.** See [docs/CANONICAL-JSON.md](docs/CANONICAL-JSON.md).
