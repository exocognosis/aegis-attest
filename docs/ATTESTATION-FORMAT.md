# Aegis attestation format

<!-- SPDX-License-Identifier: Apache-2.0 -->
_This specification is licensed under the [Apache License 2.0](../LICENSE)._

This document specifies the evidence format Aegis-PQC produces today, so that
anyone can write an independent verifier. Two independent verifiers exist: the Python reference
[`tools/aegis-verify.py`](https://github.com/exocognosis/aegis-pqc/blob/main/tools/aegis-verify.py) (needs only `pqcrypto`)
and the Rust `aegis-verify` in this repository (pure Rust, no network). Both are checked against the same
engine-generated fixtures in [`fixtures/`](../fixtures).

Status: **bundle formats 1.0, 1.1 and 1.2**, **anchor format 2**. Pre-1.0: the format may change between minor releases.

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

## Bundle format 1.1 (remediation runs)

Format 1.1 is format 1.0 plus two body fields and one leaf type. It is produced by `aegis remediate`.

| Field | Meaning |
|---|---|
| `subject` | `{repo, work_item, policy, base: {git_commit, tree_sha3}, head: {tree_sha3}}`: what was changed, from which state to which |
| `inference_leaf_count` | Number of inference records appended to the leaves |

- **`repo`** is the remote URL with any embedded credentials removed, or the directory name. `git_commit` is null unless the target is itself a git repository root.
- **`tree_sha3`** is SHA3-256 over the sorted `(path, SHA3-256(content))` pairs of the tree, excluding `.aegis/`, `.git/` and caches.

**Leaves**, in order: findings, plan steps, then one `canonical_json(record)` per model call. Each record is:

```
{op, work_item, provider, model_requested, model_answered, schema_id, prompt_sha3, response_sha3, redactions}
```

**Inference records are informative.** They are integrity-protected by the Merkle root and the signature, but a verifier must not derive a verdict from them.

**The run record** (`.aegis/attestations/<work_item>.json` in the patched tree) carries:
- the item's `inventory`, `plan` and `inference`;
- the `bundle`.

**A verifier recomputing a 1.1 bundle must:**
- check that `len(inference) == inference_leaf_count`;
- include the inference records in the Merkle leaves.

The `mutation_gate` object of a remediation run lists:
- the mutant fingerprints;
- any `equivalent_mutants`, each with a human justification;
- the new test files.

## Bundle format 1.2 (eligibility; proposed)

Format 1.2 is format 1.1 plus one signed body field, `eligibility`. `aegis remediate` produces it for every attested
work item (engine commit 35e983f). The leaves are the same as in 1.1, but each inventory finding now carries a stable `id`.

```
eligibility = {
  findings: [{id, rule, pattern}],                             # sorted by id: the findings this work item migrates
  policy:   {id, language, sha3},                              # sha3 = SHA3-256(canonical_json(policy_definition))
  scope:    {id, version, sha3, override, override_reason}     # sha3 = SHA3-256(canonical_json(scope_document))
}
```

Finding id: `"F1-" + hex(SHA3-256(canonical_json(["aegis-finding-id/1", rule_id, path, symbol, text, ordinal])))[:32]`.
`override` is true only when the item was outside the pilot scope and the operator passed `--scope-override REASON`;
the reason is signed. The run record additionally carries `policy_definition` and `scope_document`.

**A verifier checking a 1.2 bundle must** (Rust check names in parentheses):
- do everything required for 1.1;
- fail any `bundle_version` it does not know (`known_bundle_version`);
- require `eligibility` to be an object (`eligibility_present`);
- require `eligibility.policy.id == subject.policy` (`eligibility_policy_matches_subject`);
- require a non-empty list of findings whose ids are non-empty and unique (`eligibility_has_findings`);
- when the run record has an `inventory`, require each eligibility finding to exist there, once, with the same `rule`
  (`eligibility_findings_in_inventory`);
- when the run record has `policy_definition`, recompute its hash and match its `id` and `language` (`policy_hash_matches`);
- when the run record has `scope_document`, recompute its hash and match its `scope` (id) and `version` (`scope_hash_matches`);
- by default, fail a bundle whose `scope.override` is true (`scope_not_overridden`; accept with `--allow-scope-override`);
- for pilot verification, accept only a 1.2 bundle whose `eligibility.scope.sha3` equals the published pilot scope hash
  (`required_scope_matches`, `--require-scope <sha3>`), so a 1.0 or 1.1 bundle cannot stand in for a scoped run.

A bare bundle (no run record) is checked on its signature and the in-bundle rules only; the inventory, policy and
scope recomputations need the run record, as in the reference verifier.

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
| `signature.public_key_b64` (via the pinned fingerprint), `signature.signature_b64`, `signature.status` | Run-record fields other than `inventory`, `plan`, `inference`, `policy_definition`, `scope_document`, `bundle` (`refactor`, `dependency_map`, top-level `mutation_gate`) |
| `inventory` and `plan` in a run record (via `inventory_hash`, `plan_hash`, `merkle_root`); 1.1+: `inference`; 1.2: `policy_definition`, `scope_document` (via `eligibility.policy.sha3`, `eligibility.scope.sha3`) | Anchor `anchor_version`, `timestamp_source`, `evidence_bytes`, `meaning`, per-signature `standard` and `key_id` |
| Anchor `payload`, `evidence_sha3_256`, `anchored_at_utc`, `label`, both public keys and signatures, the evidence bytes | |

Policy decisions (`--min-mutation-score`) read only the signed `bundle.mutation_gate`, never the run record's
top-level copy. The test `informational_fields_are_documented_as_unsigned` pins this boundary.

## Verifier strictness (Rust `aegis-verify` vs. the Python reference)

The Rust verifier accepts every record the engine produces (see `crates/aegis-attest-core/tests/conformance.rs`)
and rejects some inputs the Python reference tolerates:

| Input | Python reference | Rust `aegis-verify` |
|---|---|---|
| `bundle_version` not `"1.0"` / `"1.1"` / `"1.2"` or `merkle_tree` != `"RFC6962-SHA3-256"` | not checked | rejected (`format_supported`) |
| `leaf_count` != number of recomputed leaves | not checked | rejected (`leaf_count_matches`) |
| 1.1: `inference` missing, `null` or not an array | missing = empty list; `null` crashes; an object passes the count check (the Merkle check still fails) | rejected (`inference_leaf_count_matches`, `merkle_root_recomputed_matches`) |
| 1.1: `inference_leaf_count` not a JSON integer (`3.0`, `true`) | accepted if `==` holds | rejected (`inference_leaf_count_matches`) |
| 1.2: `eligibility.policy.id` and `subject.policy` both missing | `None == None` passes | rejected (`eligibility_policy_matches_subject`) |
| 1.2: an eligibility finding id or rule that is empty or not a string | passes if the ids are unique and the lookup matches | rejected (`eligibility_has_findings`) |
| 1.2: the inventory holds two findings with an eligible id | last one wins | rejected (`eligibility_findings_in_inventory`) |
| 1.2: `scope.override` neither missing nor a boolean (e.g. `"false"`) | Python truthiness (`"false"` counts as overridden) | counts as overridden (fails closed) |
| 1.2: `--require-scope` value | any string | must be 64 hex characters (exit 2 otherwise) |
| Duplicate JSON object keys | last value wins | rejected (parser-differential risk) |
| `NaN`, `Infinity`, numbers overflowing to infinity, lone UTF-16 surrogates | accepted | rejected |
| Non-canonical base64 (stray characters, non-zero trailing bits) | accepted (`b64decode` discards junk) | rejected |
| Missing `anchored_at_utc` | formatted as the string `None` | rejected |
| `\|` inside `anchored_at_utc` | not checked | rejected (only `label` is checked by the reference) |
| Missing `findings` / `steps` in a run record | crashes (`KeyError`) | check fails, exit 1 |
| Fingerprint arguments | any string | must be 64 hex characters (the 40-character `key_id` is refused) |

Additional policy: `--min-mutation-score RATIO` (0.0 to 1.0) requires the signed `mutation_gate.kill_rate`.
