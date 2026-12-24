# Aegis attestation format

<!-- SPDX-License-Identifier: Apache-2.0 -->
_This specification is licensed under the [Apache License 2.0](../LICENSE)._

This document specifies the evidence format Aegis-PQC produces today, so that
anyone can write an independent verifier. Two independent verifiers exist: the Python reference
[`tools/aegis-verify.py`](https://github.com/exocognosis/aegis-pqc/blob/main/tools/aegis-verify.py) (needs only `pqcrypto`)
and the Rust `aegis-verify` in this repository (pure Rust, no network). Both are checked against the same
engine-generated fixtures in [`fixtures/`](../fixtures).

Status: **bundle formats 1.0 to 1.5**, **anchor formats 2 and 3**. Formats 1.0 to 1.2 and anchor formats track aegis-pqc main at 393eedc; 1.3 and 1.4 track c62155f; 1.5 tracks 1c9a418. Not yet covered here: ML-DSA-87 signing keys and `--require-policy`, and RFC 3161 tokens on anchor records (such an anchor verifies as before, but its token is neither checked nor reported). Pre-1.0: the format may change between minor releases.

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
| `subject` | `{repo, work_item, policy, base: {git_commit, tree_sha3}, head: {tree_sha3}, dependencies?}`: what was changed, from which state to which, and against which resolved dependencies |

`subject.dependencies` (optional, `{mode, manifest_sha3, resolved_sha3, package_count}`) is part of the signed body like
every other field. The verifier does not interpret it; editing it breaks the signature, and adding it is accepted.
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
work item. The leaves are the same as in 1.1, but each inventory finding now carries a stable `id`.

```
eligibility = {
  findings: [{id, rule, pattern, role}],                       # sorted by id: the findings this work item migrates
  policy:   {id, language, sha3},                              # sha3 = SHA3-256(canonical_json(policy_definition))
  scope:    {id, version, sha3, override, override_reason}     # sha3 = SHA3-256(canonical_json(scope_document))
}
```

`role` is `"anchor"` (code evidence; `pattern` names the matched policy pattern) or `"companion"` (migrated together with
an anchor; `pattern` is null). Like the reference, the verifier does not check `role` or `pattern`; both are signed.
Companions carry the inventory finding's own `rule`, so they pass `eligibility_findings_in_inventory` like anchors
(test `companion_findings_with_null_pattern_verify`).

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

## Bundle format 1.3 (rollout record)

Format 1.3 is format 1.2 plus one signed body field, `rollout`. The engine emits it for every attested SHIP.

```
rollout = {"strategy": "cutover"}
rollout = {strategy: "staged", setting, modes, default: "accept-both", protection_at_default: "none",
           helper: {file, version, sha3}, steps: [...], risks: [...]}
```

**A verifier checking a 1.3 bundle must**:
- do everything required for 1.2, with the same leaves and eligibility checks (every format from 1.2 on is verified like 1.2);
- cover `rollout` with the signature, like every body field (no separate check; an unsigned edit fails
  `ml_dsa_65_signature_over_bundle`);
- with `--require-rollout staged|cutover|any`, fail `policy_rollout` unless the bundle is 1.3 or later and
  `rollout` is an object whose `strategy` is the requested one (`any`: `staged` or `cutover`). A bundle older than 1.3
  fails only this check. The structure of a staged record (helper, steps, risks) is signed, not checked.

A 1.3 bundle without `rollout` is authentic and verifies when no rollout is required, as in the reference.

## Bundle format 1.4 (tolerated baseline failures)

Format 1.4 is format 1.3 plus one signed body field, `baseline_failures`, emitted only when the operator tolerated tests
that already failed before the patch.

```
baseline_failures = {"count": k, "tests": [sorted pytest node ids], "sha3": SHA3-256(canonical_json(tests))}
```

**A verifier checking a 1.4 bundle must**:
- do everything required for 1.3;
- require `baseline_failures` to be well formed (`baseline_failures_well_formed`): bundle version 1.4 or 1.5, an
  object whose `tests` is a list of strings, sorted and unique, `count` a JSON integer equal to `len(tests)` and greater
  than 0, and `sha3` the lowercase hex SHA3-256 of the canonical JSON of `tests`;
- judge a `baseline_failures` field whatever the version string says: it is malformed under any version but 1.4 and 1.5, and a
  1.4 bundle without it is malformed;
- fail `policy_baseline_failures` when the field is malformed or `count` exceeds `--max-baseline-failures` (default 0),
  so a 1.4 bundle verifies only when the relying party opts in. A bundle without the field counts as 0; when
  `--max-baseline-failures` is given and there is no field, the check is reported as passing.

## Bundle format 1.5 (system-level gates; proposed)

Format 1.5 is format 1.3 plus one signed body field, `system_gates`. `baseline_failures` stays optional and is judged as
in 1.4. `aegis remediate` emits 1.5 for every item that passes the mutation gate.

```
system_gates = {"schema": "aegis/system-gates/v1",
                "gates": {"taint_sinks_clean": {...}, "state_equivalence_fuzz_runs": {...}, "transport_boundary_check": {...}}}
```

Exactly these three gates are present. Each has a `status` of `passed`, `failed`, or `not_applicable` with a non-blank
`reason`. A passed or failed status must follow from the gate's own signed numbers (all counts are non-negative JSON
integers):

| Gate | Signed fields | Rule |
|---|---|---|
| `taint_sinks_clean` | `files_scanned`, `files_unparsed`, `unresolved`, `counts` {equality, hash, map_key, size}, `findings_sha3` | `unresolved == sum(counts)`; `passed` iff `unresolved` and `files_unparsed` are 0 |
| `state_equivalence_fuzz_runs` | `runs` [{`regime`, `passed`, `returncode`, and `seed` when seeded}], `total_runs`, `passed_runs` | totals match `runs`; `passed` iff every run passed and both regimes (`seeded`, `unseeded`) ran |
| `transport_boundary_check` | `caps`, `caps_sha3`, `objects` [{`sink`, `needed`, `cap`, ...}], `objects_checked`, `violations` | `caps_sha3 == SHA3-256(canonical_json(caps))`; counts match `objects`; `passed` iff every `needed <= cap` |

**A verifier checking a 1.5 bundle must**:
- do everything required for 1.3, and judge `baseline_failures` as in 1.4 when present;
- require the field (`system_gates_present`). It is malformed under any other version;
- require it to be well formed and self-consistent as above (`system_gates_consistent`);
- reject a `SHIP` verdict over a `failed` gate, even when validly signed (`system_gates_support_verdict`);
- for a run record, require `system_gates_evidence.taint_sinks_clean` to hash to `findings_sha3` and to hold exactly
  `unresolved` findings (`system_gates_evidence_matches`), unless that gate is `not_applicable`;
- with `--require-system-gates`, also reject older bundles and any gate that is not `passed` (`policy_system_gates`).

The gates are the signer's claims about its own runs. A verifier can show that a claim is consistent, not that the runs
happened.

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

## Artifact re-anchor record (anchor format 3)

Re-anchors a customer artifact that already carries a detached Ed25519 signature over its exact bytes (reference type:
a CycloneDX JSON SBOM). Produced by `aegis reanchor-artifact`; verified by `aegis-verify reanchor-artifact`.

```
statement = {
  anchor_version: "3",
  artifact:   {name, media_type, bytes, sha3_256, sha256},
  classical:  {algorithm: "Ed25519", signed_message: "exact artifact bytes",
               public_key_b64, key_fingerprint_sha3_256, signature_b64, signature_sha3_256},
  trust_root: {ml_dsa_65_key_id, slh_dsa_sha2_128f_key_id, from_utc, statement},
  estate:     {artifact_id | null, key_id | null},
  anchored_at_utc, timestamp_source
}
payload = "AEGIS-REANCHOR-ARTIFACT-3\n" || hex(SHA3-256(canonical_json(statement)))
record  = {anchor_version: "3", statement, payload,
           ml_dsa_65: {standard, key_id, public_key_b64, signature_b64},
           slh_dsa_sha2_128f: {standard, key_id, public_key_b64, signature_b64}}
```

`trust_root.statement` is fixed text rebuilt by the verifier:
`From <from_utc>, the ML-DSA-65 key <ml id> and the SLH-DSA-SHA2-128f key <slh id> are the trust root for this
artifact. The Ed25519 signature by key <classical fp> verified under a pinned key at that time and is kept as history;
after this time it must not be accepted on its own.` `from_utc` must equal `anchored_at_utc`.

**Two pin sets.** `--trust` / `AEGIS_TRUSTED_KEYS` pin the ML-DSA-65 and SLH-DSA keys. `--classical-trust` /
`AEGIS_CLASSICAL_TRUSTED_KEYS` pin the Ed25519 key (fingerprint = hex SHA3-256 of the raw 32-byte key). A fingerprint
given only through `--trust` never counts as a classical pin; without a classical pin the CLI exits 2.

**Checks** (every one is always reported; a missing field fails, never skips): `payload_is_string`, `format_3`
(record and statement), `payload_recomputed_matches`, `artifact_hash_matches` (SHA3-256, SHA-256, `bytes`),
`ml_dsa_65_key_pinned`, `ml_dsa_65_key_bound_in_statement`, `ml_dsa_65_valid` and the same three for `slh_dsa`
(signatures over the recomputed payload), `classical_algorithm_ed25519`, `classical_key_fingerprint_bound`,
`classical_key_pinned`, `classical_signature_hash_bound`, `classical_signature_still_valid` (re-verified here, never
taken from the signer), `trust_root_statement_matches`, and with `--anchored-not-after <RFC 3339>`,
`anchored_not_after_cutoff`.

The distinct domain prefix means a format-2 signature never verifies as format 3 or the other way round. A forgery
under a *pinned* classical key (stolen key, or a CRQC before the re-anchor) cannot be detected; re-anchor early and
set `--anchored-not-after`. `anchored_at_utc` is the signer's clock.

## Relying-party policy (verifier flags)

Evaluated over signed fields only, after the signature and pin checks, and reported under `policy`. A bundle without a
usable mutation gate fails any mutation policy.

| Flag | Check | Rule |
|---|---|---|
| `--min-mutation-score F` | `policy_mutation_score` | `killed / (total_mutants - len(equivalent_mutants)) >= F` (0..1); fails if there are no judged mutants or `killed` exceeds them |
| `--min-mutants N` | `policy_min_mutants` | `total_mutants - len(equivalent_mutants) >= N` |
| `--max-equivalent N` | `policy_max_equivalent` | `len(equivalent_mutants) <= N` (a gate object without the list has 0) |
| `--base-commit SHA` | `policy_base_commit` | `subject.base.git_commit` starts with SHA (7 to 64 hex characters, case-insensitive); null or absent fails |
| `--require-rollout staged\|cutover\|any` | `policy_rollout` | format 1.3 or later with a signed `rollout.strategy` of that value (`any`: staged or cutover) |
| `--max-baseline-failures N` | `policy_baseline_failures` | `baseline_failures.count <= N` (default 0; also evaluated, against 0, for every 1.4 bundle and any bundle carrying the field) |
| `--require-system-gates` | `policy_system_gates` | format 1.5 and every system gate `passed` (no `failed`, no `not_applicable`) |

## What the signatures cover

| Covered (tampering fails verification) | Informational only (not signed) |
|---|---|
| Every bundle field except `signature` | `signature.backend`, `signature.key_id`, `signature.algorithm`, `signature.signed_message` |
| `signature.public_key_b64` (via the pinned fingerprint), `signature.signature_b64`, `signature.status` | Run-record fields other than `inventory`, `plan`, `inference`, `policy_definition`, `scope_document`, `bundle` (`refactor`, `dependency_map`, top-level `mutation_gate`) |
| `inventory` and `plan` in a run record (via `inventory_hash`, `plan_hash`, `merkle_root`); 1.1+: `inference`; 1.2: `policy_definition`, `scope_document` (via `eligibility.policy.sha3`, `eligibility.scope.sha3`); 1.3: `rollout`; 1.4: `baseline_failures` | Anchor `anchor_version`, `timestamp_source`, `evidence_bytes`, `meaning`, per-signature `standard` and `key_id` |
| Anchor `payload`, `evidence_sha3_256`, `anchored_at_utc`, `label`, both public keys and signatures, the evidence bytes | Anchor format 3: per-signature `standard` and `key_id` |
| Anchor format 3: the whole `statement` (including `estate` and `timestamp_source`), both PQC keys and signatures, the artifact bytes, and the embedded Ed25519 key and signature (re-verified) | |

Policy decisions (`--min-mutation-score` and the other policy flags) read only the signed `bundle.mutation_gate`, never the run record's
top-level copy. The test `informational_fields_are_documented_as_unsigned` pins this boundary.

## Agreement with the Python reference

`crates/aegis-attest-core/tests/differential.rs` replays 555 cases recorded from `tools/aegis-verify.py` (aegis-pqc
1c9a418). Rust and Python reach the same verdict on 554. The other is recorded in the corpus as a documented
difference: for a `HOLD` bundle with a failed system gate, `--require-system-gates --any-verdict` passes in the
reference, which applies its failed-gate rule only to `SHIP`. Rust rejects it, because the flag is specified as every
gate `passed`. The failing check names also match, except:

- Rust-only checks: `format_supported` and `leaf_count_matches` (stricter, below); `verdict_is_ship` (Python keeps the
  verdict as a string and decides on it outside `checks`); `scope_not_overridden`, which is Python's
  `scope_override: true` inverted into a policy check.
- Format 3: when one classical decode step raises, Python marks every `classical_*` check false; Rust evaluates each
  independently (the verdict is the same, because `classical_signature_still_valid` fails in both).
- At 393eedc two inputs crashed the Python reference with a traceback (exit 1), where Rust failed cleanly: a non-object
  `eligibility` with `--require-scope`, and a non-object `subject` in a 1.2 bundle. The reference at c62155f fails both
  cleanly.
- `system_gates_evidence_matches` can fail in Rust only, when `unresolved` is a float such as `0.0`; both reject that
  bundle through `system_gates_consistent`.

## Verifier strictness (Rust `aegis-verify` vs. the Python reference)

The Rust verifier accepts every record the engine produces (see `crates/aegis-attest-core/tests/conformance.rs`)
and rejects some inputs the Python reference tolerates:

The rows marked 1.2 apply to every later format as well (1.3 and 1.4 are verified like 1.2). Nothing in the 1.3 and
1.4 checks is stricter than the reference: `policy_rollout`, `baseline_failures_well_formed` and `policy_baseline_failures`
have the same rules and names, and the differential corpus covers them. For 1.5 the only difference is the
`--require-system-gates` case above, plus counts above 2^128-1, which Rust treats as malformed.

| Input | Python reference | Rust `aegis-verify` |
|---|---|---|
| `bundle_version` not `"1.0"` to `"1.5"` or `merkle_tree` != `"RFC6962-SHA3-256"` | not checked | rejected (`format_supported`) |
| `leaf_count` != number of recomputed leaves | not checked | rejected (`leaf_count_matches`) |
| 1.1: `inference` missing, `null` or not an array | missing = empty list; `null` crashes; an object passes the count check (the Merkle check still fails) | rejected (`inference_leaf_count_matches`, `merkle_root_recomputed_matches`) |
| 1.1: `inference_leaf_count` not a JSON integer (`3.0`, `true`) | accepted if `==` holds | rejected (`inference_leaf_count_matches`) |
| 1.2: `eligibility.policy.id` and `subject.policy` both missing | `None == None` passes | rejected (`eligibility_policy_matches_subject`) |
| 1.2: an eligibility finding id or rule that is empty or not a string | passes if the ids are unique and the lookup matches | rejected (`eligibility_has_findings`) |
| 1.2: the inventory holds two findings with an eligible id | last one wins | rejected (`eligibility_findings_in_inventory`) |
| 1.2: `scope.override` neither missing nor a boolean (e.g. `"false"`) | Python truthiness (`"false"` counts as overridden) | counts as overridden (fails closed) |
| 1.2: `--require-scope` value | any string | must be 64 hex characters (exit 2 otherwise) |
| Policy: `killed` / `total_mutants` not JSON integers (`3.0`, `"3"`) | `int()` coerces | the mutation policies fail |
| Policy: `equivalent_mutants` neither absent, `null` nor an array | `len()` of whatever it is | the mutation policies fail |
| Policy: `--base-commit` shorter than 7 or not hex | check fails, exit 1 | exit 2 (usage) |
| Policy: negative `--min-mutants` / `--max-equivalent` | accepted (`--min-mutants -1` is a no-op) | exit 2 (usage) |
| Format 3: Ed25519 key or signature of the wrong length, small-order points | rejected by `cryptography` (OpenSSL) | rejected (`verify_strict`; stricter on small-order keys, irrelevant for pinned keys) |
| Format 3: `artifact.bytes` not a JSON integer | `==` on whatever it is | rejected (`artifact_hash_matches`) |
| Format 3: `--anchored-not-after` unparseable or without an offset | check fails, exit 1 | exit 2 (usage); accepted form is RFC 3339 with `Z` or `±HH:MM` |
| Format 3: `payload` present and a string | `payload_is_string` reported only when false | `payload_is_string` always reported |
| Duplicate JSON object keys | last value wins | rejected (parser-differential risk) |
| `NaN`, `Infinity`, numbers overflowing to infinity, lone UTF-16 surrogates | accepted | rejected |
| Non-canonical base64 (stray characters, non-zero trailing bits) | accepted (`b64decode` discards junk) | rejected |
| Missing `anchored_at_utc` | formatted as the string `None` | rejected |
| `\|` inside `anchored_at_utc` | not checked | rejected (only `label` is checked by the reference) |
| Missing `findings` / `steps` in a run record | crashes (`KeyError`) | check fails, exit 1 |
| Fingerprint arguments | any string | must be 64 hex characters (the 40-character `key_id` is refused) |
