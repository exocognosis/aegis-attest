//! Bundle format 1.1 (remediation runs): `subject`, `inference_leaf_count`, and
//! one Merkle leaf per inference record. Fixtures come from fixtures/generate_v11.py.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::TrustSet;
use aegis_attest_core::crypto;
use aegis_attest_core::json::Value;
use aegis_attest_core::verify::{BundlePolicy, Report, verify_bundle, verify_bundle_value};

const RUN: &str = "run-remediate-v11.json";
const COUNT_MISMATCH: &str = "run-remediate-v11-count-mismatch.json";
const ALL_BITS: &[u32] = &[0, 1, 2, 3, 4, 5, 6];
const ANY: BundlePolicy = BundlePolicy {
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
};

fn v11_trust() -> TrustSet {
    trust(&["bundle_v11_ml_dsa_65"])
}
fn verify(doc: &Value) -> Report {
    verify_bundle_value(doc, &v11_trust(), &ANY)
}
fn check(r: &Report, name: &str) -> Option<bool> {
    r.checks.iter().find(|(k, _)| *k == name).map(|(_, ok)| *ok)
}
/// The names of the checks that failed, in evaluation order.
fn failed(r: &Report) -> Vec<&'static str> {
    r.checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(k, _)| *k)
        .collect()
}
fn inference(doc: &Value) -> Vec<Value> {
    doc.get("inference").unwrap().as_array().unwrap().to_vec()
}

#[test]
fn v11_run_record_verifies_byte_for_byte_under_default_policy() {
    let r = verify_bundle(&bytes(RUN), &v11_trust(), &BundlePolicy::default());
    assert!(r.ok, "{r:?}");
    assert_eq!(r.verdict.as_deref(), Some("SHIP"));
    assert_eq!(r.signer_fingerprints, vec![fp("bundle_v11_ml_dsa_65")]);
    let names: Vec<_> = r.checks.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        names,
        [
            "known_bundle_version",
            "format_supported",
            "signed",
            "signer_pinned",
            "ml_dsa_65_signature_over_bundle",
            "inventory_hash_matches",
            "plan_hash_matches",
            "inference_leaf_count_matches",
            "merkle_root_recomputed_matches",
            "leaf_count_matches",
        ]
    );
}

#[test]
fn v11_fixture_shape_matches_the_spec() {
    let doc = load(RUN);
    let b = doc.get("bundle").unwrap();
    assert_eq!(b.get("bundle_version").unwrap().as_str(), Some("1.1"));
    let n = inference(&doc).len();
    assert_eq!(n, 3);
    assert_eq!(b.get("inference_leaf_count"), Some(&Value::Int("3".into())));
    let findings = doc.get("inventory").unwrap().get("findings").unwrap();
    let steps = doc.get("plan").unwrap().get("steps").unwrap();
    let total = findings.as_array().unwrap().len() + steps.as_array().unwrap().len() + n;
    assert_eq!(b.get("leaf_count"), Some(&Value::Int(total.to_string())));
    let subj = b.get("subject").unwrap();
    for k in ["repo", "work_item", "policy", "base", "head"] {
        assert!(subj.get(k).is_some(), "subject.{k}");
    }
}

#[test]
fn v11_signer_fingerprint_matches_trust_json() {
    let pk = load(RUN)
        .get("bundle")
        .unwrap()
        .get("signature")
        .unwrap()
        .get("public_key_b64")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let pk = crypto::b64decode(&pk).unwrap();
    assert_eq!(pk.len(), crypto::ML_DSA_65_PK_LEN);
    assert_eq!(crypto::fingerprint(&pk), fp("bundle_v11_ml_dsa_65"));
}

#[test]
fn v11_record_under_another_pinned_key_is_rejected() {
    let r = verify_bundle(&bytes(RUN), &bundle_trust(), &ANY);
    assert!(!r.ok);
    assert_eq!(failed(&r), ["signer_pinned"]);
}

#[test]
fn tampered_inference_record_is_rejected() {
    let doc = load(RUN);
    let mut inf = inference(&doc);
    inf[0] = set(&inf[0], "model_answered", s("some-other-model"));
    let r = verify(&set(&doc, "inference", Value::Array(inf)));
    assert!(!r.ok);
    assert_eq!(failed(&r), ["merkle_root_recomputed_matches"]);
}

#[test]
fn every_inference_record_mutation_is_rejected() {
    let doc = load(RUN);
    let inf = inference(&doc);
    let mut tally = Tally::new("inference records");
    for (i, rec) in inf.iter().enumerate() {
        for (label, m) in mutations(rec, ALL_BITS) {
            let mut t = inf.clone();
            t[i] = m;
            let ok = verify(&set(&doc, "inference", Value::Array(t))).ok;
            tally.expect_rejected(format!("inference[{i}] {label}"), ok);
        }
    }
    tally.assert_all_rejected();
}

#[test]
fn reordered_inference_records_are_rejected() {
    let doc = load(RUN);
    let mut inf = inference(&doc);
    inf.swap(0, 1);
    let r = verify(&set(&doc, "inference", Value::Array(inf)));
    assert_eq!(failed(&r), ["merkle_root_recomputed_matches"]);
}

#[test]
fn dropped_inference_record_is_rejected() {
    let doc = load(RUN);
    for i in 0..inference(&doc).len() {
        let mut inf = inference(&doc);
        inf.remove(i);
        let r = verify(&set(&doc, "inference", Value::Array(inf)));
        assert!(!r.ok);
        assert_eq!(
            failed(&r),
            [
                "inference_leaf_count_matches",
                "merkle_root_recomputed_matches",
                "leaf_count_matches"
            ],
            "drop {i}"
        );
    }
}

#[test]
fn added_inference_record_is_rejected() {
    let doc = load(RUN);
    let mut inf = inference(&doc);
    inf.push(inf[0].clone());
    let r = verify(&set(&doc, "inference", Value::Array(inf)));
    assert!(!r.ok);
    assert_eq!(check(&r, "inference_leaf_count_matches"), Some(false));
}

#[test]
fn signed_inference_count_mismatch_is_rejected_by_the_count_check_alone() {
    // Re-signed by the pinned key with inference_leaf_count = 2 and an honest Merkle root.
    let r = verify_bundle(&bytes(COUNT_MISMATCH), &v11_trust(), &ANY);
    assert!(!r.ok);
    assert!(r.checks.len() > 1);
    assert_eq!(failed(&r), ["inference_leaf_count_matches"]);
}

#[test]
fn unsigned_edit_of_inference_count_is_rejected() {
    let doc = load(RUN);
    for v in [
        Value::Int("2".into()),
        Value::Int("4".into()),
        s("3"),
        Value::Null,
    ] {
        let d = set_path(&doc, &["bundle", "inference_leaf_count"], v.clone());
        assert!(!verify(&d).ok, "{v:?}");
    }
}

#[test]
fn edited_subject_is_rejected() {
    let doc = load(RUN);
    let subj = doc.get("bundle").unwrap().get("subject").unwrap().clone();
    let r = verify(&set_path(
        &doc,
        &["bundle", "subject", "repo"],
        s("someone-else/repo"),
    ));
    assert_eq!(failed(&r), ["ml_dsa_65_signature_over_bundle"]);

    let mut tally = Tally::new("subject");
    for (label, m) in mutations(&subj, ALL_BITS) {
        let ok = verify(&set_path(&doc, &["bundle", "subject"], m)).ok;
        tally.expect_rejected(format!("subject {label}"), ok);
    }
    tally.assert_all_rejected();
}

#[test]
fn removed_subject_is_rejected() {
    let doc = load(RUN);
    let mut b = obj(doc.get("bundle").unwrap());
    b.remove("subject");
    assert!(!verify(&set(&doc, "bundle", Value::Object(b))).ok);
}

#[test]
fn missing_null_or_non_array_inference_is_rejected() {
    let doc = load(RUN);
    let mut m = obj(&doc);
    m.remove("inference");
    let mut cases = vec![Value::Object(m)];
    for v in [Value::Null, Value::Object(Default::default()), s("[]")] {
        cases.push(set(&doc, "inference", v));
    }
    for d in cases {
        let r = verify(&d);
        assert!(!r.ok);
        assert_eq!(check(&r, "inference_leaf_count_matches"), Some(false));
        assert_eq!(check(&r, "merkle_root_recomputed_matches"), Some(false));
    }
}

#[test]
fn version_downgrade_and_unknown_versions_are_rejected() {
    let doc = load(RUN);
    for v in ["1.0", "1.2", "2.0", "1.1 "] {
        let r = verify(&set_path(&doc, &["bundle", "bundle_version"], s(v)));
        assert!(!r.ok, "{v}");
    }
    // A 1.0 record relabelled as 1.1 fails (it was signed as 1.0 and carries no inference).
    let r10 = load("run-ship.json");
    let r = verify_bundle_value(
        &set_path(&r10, &["bundle", "bundle_version"], s("1.1")),
        &bundle_trust(),
        &ANY,
    );
    assert!(!r.ok);
    assert_eq!(check(&r, "ml_dsa_65_signature_over_bundle"), Some(false));
}

#[test]
fn v10_records_ignore_an_inference_field() {
    // Format 1.0 never reads `inference`, like the reference verifier.
    let doc = load("run-ship.json");
    let d = set(&doc, "inference", Value::Array(inference(&load(RUN))));
    assert!(verify_bundle_value(&d, &bundle_trust(), &BundlePolicy::default()).ok);
}
