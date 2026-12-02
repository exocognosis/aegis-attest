# Aegis attestation format

<!-- SPDX-License-Identifier: Apache-2.0 -->
_This specification is licensed under the [Apache License 2.0](../LICENSE)._

This document specifies the evidence format Aegis-PQC produces today, so that
anyone can write an independent verifier. Two independent verifiers exist: the Python reference
[`tools/aegis-verify.py`](https://github.com/exocognosis/aegis-pqc/blob/main/tools/aegis-verify.py) (needs only `pqcrypto`)
and the Rust `aegis-verify` in this repository (pure Rust, no network). Both are checked against the same
engine-generated fixtures in [`fixtures/`](../fixtures).

Status: **bundle format 1.0**, **anchor format 2**. Pre-1.0: the format may change between minor releases.

## Bundle (format 1.0)

A bundle is a JSON object. Every field except `signature` is the **body**.

| Field | Meaning |
|---|---|
| `bundle_version` | `"1.0"` |
| `tool`, `tool_version` | `"aegis-pqc"` and the engine version |
| `created_at_utc` | ISO 8601 time the bundle was produced (signer clock) |
| `merkle_tree` | `"RFC6962-SHA3-256"` |
| `merkle_root` | Hex root over the evidence leaves (see below) |
| `leaf_count` | Number of leaves |
| `inventory_hash`, `plan_hash` | SHA3-256 (hex) of the canonical inventory and plan |
| `standards_coverage` | Which FIPS standard is used for what |
| `mutation_gate` | Gate result object, or `null` for an inventory-only scan |
| `verdict` | `SHIP` only if the gate passed **and** the bundle is signed; otherwise `HOLD - ...` or `INVENTORY-ONLY - ...` |
| `signature` | Signature object (see below) |

A run record (`aegis-run.json`) wraps the bundle together with the full `inventory` and `plan`, so a verifier can recompute every hash.

### Canonical JSON

`canonical_json(x)` is UTF-8 JSON with keys sorted, separators `,` and `:`, and no ASCII escaping
(Python: `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
This is close to, but not guaranteed identical to, RFC 8785 JCS for every floating-point value.
The exact differences are listed in [CANONICAL-JSON.md](CANONICAL-JSON.md). Moving to strict JCS is on the [roadmap](https://github.com/exocognosis/aegis-pqc/blob/main/docs/ROADMAP.md).

### Evidence leaves and Merkle tree

Leaves, in order: `canonical_json(finding)` for each inventory finding, then `canonical_json(step)` for each plan step.

The tree follows RFC 6962 with H = SHA3-256:

- empty tree: `H("")`
- leaf: `H(0x00 || leaf)`
- node: `H(0x01 || left || right)`, where the left subtree holds the largest power of two strictly less than n leaves

### Signature

```
message = "AEGIS-BUNDLE-v1\n" || hex(SHA3-256(canonical_json(body)))
```

The signature object holds `algorithm`, `status` (`SIGNED` or `UNSIGNED - <reason>`), `backend`
(`local-key-file`, `aws-kms` or `kms-simulated-transport`), `key_id`, `public_key_b64` (the raw 1,952-byte
ML-DSA-65 public key) and `signature_b64` (an ML-DSA-65 signature, FIPS 204).

### Verification

1. `status` must be `SIGNED`.
2. `fingerprint = hex(SHA3-256(raw_public_key))` must be in the verifier's **pinned** set. Never trust the embedded key on its own.
3. Verify the ML-DSA-65 signature over `message`, computed from the received body.
4. If the run record includes them, recompute `inventory_hash`, `plan_hash` and `merkle_root`; all must match.
5. Policy (the reference verifier's default): require `verdict` to start with `SHIP`.

The signer metadata fields (`backend`, `kms_key_id`) sit outside the signed body and are informational only.

## Re-anchor record (format 2)

Countersigns existing evidence under both FIPS 204 and FIPS 205.

```
payload = "AEGIS-REANCHOR-1|" || hex(SHA3-256(evidence)) || "|" || anchored_at_utc || "|" || label
```

The record carries `payload`, `evidence_sha3_256`, `anchored_at_utc`, `label`, and two signature objects:
`ml_dsa_65` and `slh_dsa_sha2_128f`, each with `key_id`, `public_key_b64` and `signature_b64`.

To verify, recompute `payload` from the evidence bytes and the record's time and label, then require:

- it equals the stored `payload`,
- both signatures verify over it,
- both key fingerprints are pinned.

`anchored_at_utc` is the signer's own clock (`timestamp_source` says so). It is not a third-party timestamp.

## What the signatures cover

| Covered (tampering fails verification) | Informational only (not signed) |
|---|---|
| Every bundle field except `signature` | `signature.backend`, `signature.key_id`, `signature.algorithm`, `signature.signed_message` |
| `signature.public_key_b64` (via the pinned fingerprint), `signature.signature_b64`, `signature.status` | Run-record fields other than `inventory`, `plan`, `bundle` (`refactor`, `dependency_map`, top-level `mutation_gate`) |
| `inventory` and `plan` in a run record (via `inventory_hash`, `plan_hash`, `merkle_root`) | Anchor `anchor_version`, `timestamp_source`, `evidence_bytes`, `meaning`, per-signature `standard` and `key_id` |
| Anchor `payload`, `evidence_sha3_256`, `anchored_at_utc`, `label`, both public keys and signatures, the evidence bytes | |

Policy decisions (`--min-mutation-score`) read only the signed `bundle.mutation_gate`, never the run record's
top-level copy. The test `informational_fields_are_documented_as_unsigned` pins this boundary.

## Verifier strictness (Rust `aegis-verify` vs. the Python reference)

The Rust verifier accepts every record the engine produces (see `crates/aegis-attest-core/tests/conformance.rs`)
and rejects some inputs the Python reference tolerates:

| Input | Python reference | Rust `aegis-verify` |
|---|---|---|
| `bundle_version` != `"1.0"` or `merkle_tree` != `"RFC6962-SHA3-256"` | not checked | rejected (`format_supported`) |
| `leaf_count` != number of recomputed leaves | not checked | rejected (`leaf_count_matches`) |
| Duplicate JSON object keys | last value wins | rejected (parser-differential risk) |
| `NaN`, `Infinity`, numbers overflowing to infinity, lone UTF-16 surrogates | accepted | rejected |
| Non-canonical base64 (stray characters, non-zero trailing bits) | accepted (`b64decode` discards junk) | rejected |
| Missing `anchored_at_utc` | formatted as the string `None` | rejected |
| `\|` inside `anchored_at_utc` | not checked | rejected (only `label` is checked by the reference) |
| Missing `findings` / `steps` in a run record | crashes (`KeyError`) | check fails, exit 1 |
| Fingerprint arguments | any string | must be 64 hex characters (the 40-character `key_id` is refused) |

Additional policy: `--min-mutation-score RATIO` (0.0 to 1.0) requires the signed `mutation_gate.kill_rate`.
