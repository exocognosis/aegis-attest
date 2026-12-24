//! Bundle format 1.5 (signed `system_gates`). Fixtures: fixtures/generate_v15.py.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::TrustSet;
use aegis_attest_core::crypto::{b64encode, fingerprint};
use aegis_attest_core::json::{self, Value};
use aegis_attest_core::merkle::sha3_hex;
use aegis_attest_core::system_gates::{FUZZ, TAINT, TRANSPORT, check};
use aegis_attest_core::verify::{
    BundlePolicy, Report, bundle_body, bundle_signing_message, verify_bundle, verify_bundle_value,
};

const V15: &str = "run-remediate-v15.json";

fn t15() -> TrustSet {
    trust(&["bundle_v15_ml_dsa_65"])
}
fn policy(f: impl FnOnce(&mut BundlePolicy)) -> BundlePolicy {
    let mut p = BundlePolicy::default();
    f(&mut p);
    p
}
fn any() -> BundlePolicy {
    policy(|p| p.any_verdict = true)
}
fn require() -> BundlePolicy {
    policy(|p| p.require_system_gates = true)
}
fn failed(r: &Report) -> Vec<&'static str> {
    r.checks
        .iter()
        .chain(&r.policy)
        .filter(|(_, ok)| !ok)
        .map(|(k, _)| *k)
        .collect()
}
fn verify_file(f: &str, p: &BundlePolicy) -> Vec<&'static str> {
    let r = verify_bundle(&bytes(f), &t15(), p);
    assert_eq!(r.ok, failed(&r).is_empty());
    failed(&r)
}
fn j(text: &str) -> Value {
    json::parse(text.as_bytes()).unwrap()
}

/// Edit the signed body and re-sign it with a test key pinned in the returned trust set.
fn resign(doc: &Value, edit: impl FnOnce(Value) -> Value) -> (Value, TrustSet) {
    use ml_dsa::{MlDsa65, SigningKey};
    let sk = SigningKey::<MlDsa65>::from_seed(&[15u8; 32].into());
    let vk = sk.expanded_key().verifying_key().encode().to_vec();
    let b = doc.get("bundle").unwrap();
    let body = edit(bundle_body(b.as_object().unwrap()));
    let sig = sk
        .expanded_key()
        .sign_deterministic(&bundle_signing_message(&body), b"")
        .unwrap()
        .encode()
        .to_vec();
    let mut so = obj(b.get("signature").unwrap());
    so.insert("signature_b64".into(), s(&b64encode(&sig)));
    so.insert("public_key_b64".into(), s(&b64encode(&vk)));
    let mut nb = obj(&body);
    nb.insert("signature".into(), Value::Object(so));
    let mut t = TrustSet::new();
    t.add(&fingerprint(&vk)).unwrap();
    (set(doc, "bundle", Value::Object(nb)), t)
}

/// Verify V15 with one gate's fields replaced and the body re-signed.
fn with_gate(gate: &str, fields: &str, p: &BundlePolicy) -> Vec<&'static str> {
    let (d, t) = resign(&load(V15), |b| {
        obj(&j(fields)).into_iter().fold(b, |b, (k, v)| {
            set_path(&b, &["system_gates", "gates", gate, &k], v)
        })
    });
    failed(&verify_bundle_value(&d, &t, p))
}

#[test]
fn engine_15_records_verify() {
    let r = verify_bundle(&bytes(V15), &t15(), &require());
    assert!(r.ok, "{:?}", failed(&r));
    for k in [
        "system_gates_present",
        "system_gates_consistent",
        "system_gates_support_verdict",
        "system_gates_evidence_matches",
    ] {
        assert!(r.checks.contains(&(k, true)), "{k}");
    }
    assert!(r.policy.contains(&("policy_system_gates", true)));
    let pinned = policy(|p| p.require_scope = Some(fp("pilot_scope_v15_sha3")));
    assert!(verify_file(V15, &pinned).is_empty());
    // a bare bundle has no run record, so there is no evidence to compare
    let bare = load(V15).get("bundle").unwrap().clone();
    let r = verify_bundle_value(&bare, &t15(), &require());
    assert!(
        r.ok && !r
            .checks
            .iter()
            .any(|c| c.0 == "system_gates_evidence_matches")
    );
}

#[test]
fn tolerated_baseline_failures_still_need_an_opt_in_under_15() {
    let f = "run-remediate-v15-baseline.json";
    let cap = |n| policy(|p| p.max_baseline_failures = Some(n));
    assert_eq!(
        verify_file(f, &BundlePolicy::default()),
        ["policy_baseline_failures"]
    );
    assert_eq!(verify_file(f, &cap(1)), ["policy_baseline_failures"]);
    assert!(verify_file(f, &cap(2)).is_empty());
}

#[test]
fn engine_resigned_records_fail_their_check() {
    let na = "run-remediate-v15-not-applicable.json";
    assert!(verify_file(na, &BundlePolicy::default()).is_empty());
    assert_eq!(verify_file(na, &require()), ["policy_system_gates"]);

    let hold = "run-remediate-v15-hold.json";
    assert_eq!(
        verify_file(hold, &BundlePolicy::default()),
        ["verdict_is_ship"]
    );
    assert!(
        verify_file(hold, &any()).is_empty(),
        "an honest HOLD is authentic"
    );
    // every gate must have passed, whatever the verdict (the reference accepts this one)
    let both = policy(|p| (p.any_verdict, p.require_system_gates) = (true, true));
    assert_eq!(verify_file(hold, &both), ["policy_system_gates"]);

    for (f, want) in [
        ("ship-over-failed", &["system_gates_support_verdict"][..]),
        (
            "omitted",
            &[
                "system_gates_present",
                "system_gates_consistent",
                "system_gates_support_verdict",
                "system_gates_evidence_matches",
            ],
        ),
        (
            "as-v13",
            &["system_gates_present", "system_gates_support_verdict"],
        ),
        (
            "false-pass",
            &["system_gates_consistent", "system_gates_support_verdict"],
        ),
    ] {
        assert_eq!(
            verify_file(&format!("run-remediate-v15-{f}.json"), &any()),
            want,
            "{f}"
        );
    }
    // bundles without system gates fail only the flag
    let r = verify_bundle(&bytes("run-ship.json"), &bundle_trust(), &require());
    assert_eq!(failed(&r), ["policy_system_gates"]);
}

#[test]
fn validly_signed_gates_that_contradict_their_numbers_are_rejected() {
    const BAD: [&str; 2] = ["system_gates_consistent", "system_gates_support_verdict"];
    let p = BundlePolicy::default();
    for (gate, fields) in [
        (TAINT, r#"{"files_unparsed":1}"#),
        (TAINT, r#"{"status":"failed"}"#),
        (TAINT, r#"{"status":"skipped"}"#),
        (
            TAINT,
            r#"{"counts":{"equality":0,"hash":0,"map_key":0,"size":1}}"#,
        ),
        (TAINT, r#"{"counts":{"equality":0,"hash":0,"map_key":0}}"#),
        (FUZZ, r#"{"runs":[],"total_runs":0,"passed_runs":0}"#),
        (FUZZ, r#"{"total_runs":3}"#),
        // both regimes are required
        (
            FUZZ,
            r#"{"runs":[{"regime":"seeded","seed":0,"passed":true,"returncode":0}],"total_runs":1,"passed_runs":1}"#,
        ),
        (
            FUZZ,
            r#"{"runs":[{"regime":"seeded","seed":0,"passed":true,"returncode":0},{"regime":"unseeded","passed":false,"returncode":1}],"passed_runs":1}"#,
        ),
        (TRANSPORT, r#"{"caps":{"cookie":1048576}}"#),
        (
            TRANSPORT,
            r#"{"objects":[{"sink":"cookie","needed":5000,"cap":4096}],"objects_checked":1,"violations":1}"#,
        ),
        (
            TRANSPORT,
            r#"{"objects":[{"sink":"cookie","needed":5000,"cap":4096}],"objects_checked":1,"violations":0}"#,
        ),
        // U+001C is whitespace to the reference, so this reason is empty
        (
            TRANSPORT,
            r#"{"status":"not_applicable","reason":" \u001c"}"#,
        ),
    ] {
        assert_eq!(with_gate(gate, fields, &p), BAD, "{gate} {fields}");
    }
    // controls: consistent edits of the same fields verify
    for (gate, fields) in [
        (
            TRANSPORT,
            r#"{"objects":[{"sink":"cookie","needed":4096,"cap":4096}],"objects_checked":1}"#,
        ),
        (
            TRANSPORT,
            r#"{"status":"not_applicable","reason":"not implemented for Go"}"#,
        ),
        (TAINT, r#"{"files_scanned":7}"#),
    ] {
        assert!(with_gate(gate, fields, &p).is_empty(), "{gate} {fields}");
    }
}

#[test]
fn evidence_must_hash_to_the_signed_findings_and_match_their_count() {
    let hold = load("run-remediate-v15-hold.json");
    let ev = hold
        .get("system_gates_evidence")
        .unwrap()
        .get(TAINT)
        .unwrap();
    let mut tally = Tally::new("1.5 evidence");
    for (label, m) in mutations(ev, &[0, 5]) {
        let d = set_path(&hold, &["system_gates_evidence", TAINT], m);
        let r = verify_bundle_value(&d, &t15(), &any());
        tally.expect_rejected(label, r.ok);
        assert_eq!(failed(&r), ["system_gates_evidence_matches"]);
    }
    tally.assert_all_rejected();

    // a signer who hides the findings but signs the matching hash is caught by the count
    let empty = Value::Array(vec![]);
    let h = sha3_hex(&empty.canonical());
    let (d, t) = resign(&hold, |b| {
        set_path(
            &b,
            &["system_gates", "gates", TAINT, "findings_sha3"],
            s(&h),
        )
    });
    let d = set_path(&d, &["system_gates_evidence", TAINT], empty);
    let r = verify_bundle_value(&d, &t, &any());
    assert_eq!(failed(&r), ["system_gates_evidence_matches"]);
}

#[test]
fn every_signed_gate_leaf_mutation_is_rejected() {
    let doc = load(V15);
    let gates = doc.get("bundle").unwrap().get("system_gates").unwrap();
    let mut tally = Tally::new("1.5 system_gates leaves");
    for (label, m) in mutations(gates, &[0, 1, 2, 3, 4, 5, 6]) {
        let d = set_path(&doc, &["bundle", "system_gates"], m);
        let r = verify_bundle_value(&d, &t15(), &BundlePolicy::default());
        tally.expect_rejected(label, r.ok);
        assert!(failed(&r).contains(&"ml_dsa_65_signature_over_bundle"));
    }
    tally.assert_all_rejected();
}

#[test]
fn junk_and_overflowing_numbers_are_errors_not_panics() {
    assert!(check(None).is_err());
    let gates = load(V15)
        .get("bundle")
        .unwrap()
        .get("system_gates")
        .unwrap()
        .clone();
    assert!(check(Some(&gates)).is_ok());
    let max = u128::MAX.to_string();
    let counts = j(&format!(
        r#"{{"equality":{max},"hash":1,"map_key":0,"size":0}}"#
    ));
    let over = set_path(&gates, &["gates", TAINT, "counts"], counts);
    assert!(check(Some(&over)).unwrap_err().contains("malformed"));
    for junk in [
        "null",
        "[]",
        "{}",
        r#"{"schema":"aegis/system-gates/v1","gates":[]}"#,
    ] {
        assert!(check(Some(&j(junk))).is_err(), "{junk}");
    }
}
