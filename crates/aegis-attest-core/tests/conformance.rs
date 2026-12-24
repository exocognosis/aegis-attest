//! Cross-language conformance: fixtures produced by the Python engine
//! (fixtures/generate.py) must verify byte-for-byte in Rust.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::json::{self, Value};
use aegis_attest_core::verify::{BundlePolicy, evidence_leaves, verify_anchor, verify_bundle};
use aegis_attest_core::{crypto, merkle};
use base64::Engine;

fn any() -> BundlePolicy {
    BundlePolicy {
        any_verdict: true,
        min_mutation_score: None,
        allow_scope_override: false,
        require_scope: None,
        min_mutants: None,
        max_equivalent: None,
        base_commit: None,
        require_rollout: None,
        max_baseline_failures: None,
        require_system_gates: false,
    }
}

#[test]
fn ship_run_record_and_bare_bundle_verify_under_default_policy() {
    for f in ["run-ship.json", "bundle-ship.json"] {
        let r = verify_bundle(&bytes(f), &bundle_trust(), &BundlePolicy::default());
        assert!(r.ok, "{f}: {r:?}");
        assert_eq!(r.verdict.as_deref(), Some("SHIP"));
    }
    let r = verify_bundle(
        &bytes("run-ship.json"),
        &bundle_trust(),
        &BundlePolicy::default(),
    );
    let names: Vec<_> = r.checks.iter().map(|c| c.0).collect();
    for n in [
        "signed",
        "signer_pinned",
        "ml_dsa_65_signature_over_bundle",
        "inventory_hash_matches",
        "plan_hash_matches",
        "merkle_root_recomputed_matches",
        "leaf_count_matches",
    ] {
        assert!(names.contains(&n), "missing check {n}");
    }
    let strict = BundlePolicy {
        any_verdict: false,
        min_mutation_score: Some(1.0),
        allow_scope_override: false,
        require_scope: None,
        min_mutants: None,
        max_equivalent: None,
        base_commit: None,
        require_rollout: None,
        max_baseline_failures: None,
        require_system_gates: false,
    };
    assert!(verify_bundle(&bytes("run-ship.json"), &bundle_trust(), &strict).ok);
}

#[test]
fn non_ship_bundles_are_authentic_with_any_verdict() {
    for f in [
        "run-hold.json",
        "run-inventory-only.json",
        "run-canonical-stress.json",
    ] {
        let r = verify_bundle(&bytes(f), &bundle_trust(), &any());
        assert!(r.ok && r.authentic, "{f}: {r:?}");
    }
}

#[test]
fn anchors_verify() {
    let t = anchor_trust();
    for (a, e) in [
        ("run-ship.json.anchor.json", bytes("run-ship.json")),
        ("evidence.bin.anchor.json", bytes("evidence.bin")),
        ("empty.anchor.json", Vec::new()),
    ] {
        let r = verify_anchor(&bytes(a), &e, &t);
        assert!(r.ok, "{a}: {r:?}");
        assert_eq!(r.verdict.as_deref(), Some("ANCHORED"));
    }
}

#[test]
fn canonical_json_vectors_match_python_byte_for_byte() {
    let vectors = load("canonical-vectors.json");
    let mut n = 0;
    for v in vectors.as_array().unwrap() {
        let input = v.get("input").unwrap().as_str().unwrap();
        let want = v
            .get("canonical_b64")
            .unwrap()
            .as_str()
            .map(|b| base64::engine::general_purpose::STANDARD.decode(b).unwrap());
        let parsed = json::parse(input.as_bytes());
        let python_emitted_non_json = want.as_deref().is_some_and(|w| {
            let w = String::from_utf8_lossy(w);
            w.contains("Infinity") || w.contains("NaN")
        });
        if python_emitted_non_json {
            // Python turns 1E400 into `Infinity` (not JSON). We reject the input instead.
            assert!(parsed.is_err(), "{input} should be rejected");
        } else {
            assert_eq!(parsed.unwrap().canonical(), want.unwrap(), "vector {input}");
            n += 1;
        }
    }
    assert!(n >= 15, "only {n} vectors compared");
}

#[test]
fn stress_fixture_hashes_recompute() {
    let run = load("run-canonical-stress.json");
    let b = run.get("bundle").unwrap();
    for (part, field) in [("inventory", "inventory_hash"), ("plan", "plan_hash")] {
        let got = merkle::sha3_hex(&run.get(part).unwrap().canonical());
        assert_eq!(Some(got.as_str()), b.get(field).unwrap().as_str(), "{part}");
    }
    let leaves = evidence_leaves(run.get("inventory").unwrap(), run.get("plan").unwrap()).unwrap();
    assert_eq!(
        Some(hex::encode(merkle::root(&leaves)).as_str()),
        b.get("merkle_root").unwrap().as_str()
    );
}

#[test]
fn merkle_vectors_match_python() {
    for v in load("merkle-vectors.json").as_array().unwrap() {
        let n: usize = match v.get("n").unwrap() {
            Value::Int(s) => s.parse().unwrap(),
            _ => panic!(),
        };
        let leaves: Vec<Vec<u8>> = (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect();
        assert_eq!(
            Some(hex::encode(merkle::root(&leaves)).as_str()),
            v.get("root").unwrap().as_str(),
            "n={n}"
        );
    }
}

#[test]
fn fingerprints_in_trust_json_match_embedded_keys() {
    let run = load("run-ship.json");
    let pk = run
        .get("bundle")
        .unwrap()
        .get("signature")
        .unwrap()
        .get("public_key_b64")
        .unwrap();
    let pk = crypto::b64decode(pk.as_str().unwrap()).unwrap();
    assert_eq!(pk.len(), crypto::ML_DSA_65_PK_LEN);
    assert_eq!(crypto::fingerprint(&pk), fp("bundle_ml_dsa_65"));
}
