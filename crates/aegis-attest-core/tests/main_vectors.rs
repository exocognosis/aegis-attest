//! Known-good / known-bad verify examples from aegis-pqc main (bundle format 1.2, the
//! qualification scope, `role` on eligibility findings) and the relying-party policy flags
//! (aegis-pqc PR #29). Fixtures: fixtures/generate_main.py.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::TrustSet;
use aegis_attest_core::crypto::{b64encode, fingerprint};
use aegis_attest_core::json::{self, Value};
use aegis_attest_core::verify::{
    BundlePolicy, Report, bundle_body, bundle_signing_message, mutation_score, verify_bundle_value,
};

fn txt(name: &str) -> String {
    String::from_utf8(bytes(name)).unwrap().trim().to_string()
}
fn signer() -> TrustSet {
    let mut t = TrustSet::new();
    t.add(&txt("verify/trusted-signer.txt")).unwrap();
    t
}
fn scope() -> String {
    txt("verify/scope-sha3.txt")
}
fn pilot(scope: &str) -> BundlePolicy {
    BundlePolicy {
        require_scope: Some(scope.into()),
        ..BundlePolicy::default()
    }
}
fn failed(r: &Report) -> Vec<&'static str> {
    r.checks
        .iter()
        .chain(&r.policy)
        .filter(|(_, ok)| !ok)
        .map(|(k, _)| *k)
        .collect()
}

#[test]
fn known_good_verifies_and_known_bad_fail_for_their_documented_reason() {
    let good = load("verify/good/aegis-run.json");
    let r = verify_bundle_value(&good, &signer(), &pilot(&scope()));
    assert!(r.ok, "{:?}", failed(&r));
    assert_eq!(
        fp("verify_bundle_ml_dsa_65"),
        txt("verify/trusted-signer.txt")
    );
    assert_eq!(fp("verify_scope_sha3"), scope());
    for (f, want) in [
        (
            "verify/bad/edited-signed-field.json",
            &["ml_dsa_65_signature_over_bundle"][..],
        ),
        (
            "verify/bad/edited-inventory.json",
            &["inventory_hash_matches", "merkle_root_recomputed_matches"],
        ),
        (
            "verify/bad/edited-scope-document.json",
            &["scope_hash_matches"],
        ),
        ("verify/bad/unpinned-signer.json", &["signer_pinned"]),
    ] {
        let r = verify_bundle_value(&load(f), &signer(), &pilot(&scope()));
        assert!(!r.ok, "{f} accepted");
        assert_eq!(failed(&r), want, "{f}");
    }
    // any other trust value or scope hash fails the good bundle
    let r = verify_bundle_value(&good, &bundle_trust(), &pilot(&scope()));
    assert_eq!(failed(&r), ["signer_pinned"]);
    let r = verify_bundle_value(&good, &signer(), &pilot(&"0".repeat(64)));
    assert_eq!(failed(&r), ["required_scope_matches"]);
}

#[test]
fn main_v12_shape_has_roles_and_the_qualification_scope() {
    let good = load("verify/good/aegis-run.json");
    let el = good.get("bundle").unwrap().get("eligibility").unwrap();
    for f in el.get("findings").unwrap().as_array().unwrap() {
        let role = f.get("role").unwrap().as_str().unwrap();
        assert!(role == "anchor" || role == "companion", "{role}");
    }
    assert_eq!(
        el.get("scope").unwrap().get("sha3").unwrap().as_str(),
        Some(scope().as_str())
    );
}

/// Re-sign an edited body with a test key; returns the document and a trust set pinning that key.
fn resign(doc: &Value, edit: impl FnOnce(Value) -> Value) -> (Value, TrustSet) {
    use ml_dsa::{MlDsa65, SigningKey};
    let sk = SigningKey::<MlDsa65>::from_seed(&[29u8; 32].into());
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

fn j(text: &str) -> Value {
    json::parse(text.as_bytes()).unwrap()
}

#[test]
fn subject_dependencies_inside_the_signed_body_still_verify() {
    let deps = j(
        r#"{"mode":"locked-hashes","manifest_sha3":"aa","resolved_sha3":"bb","package_count":3}"#,
    );
    let (d, t) = resign(&load("verify/good/aegis-run.json"), |b| {
        set_path(&b, &["subject", "dependencies"], deps)
    });
    let r = verify_bundle_value(&d, &t, &pilot(&scope()));
    assert!(r.ok, "{:?}", failed(&r));
    // and it is signed: editing it afterwards breaks the signature
    let edited = set_path(
        &d,
        &["bundle", "subject", "dependencies", "package_count"],
        Value::Int("4".into()),
    );
    assert_eq!(
        failed(&verify_bundle_value(&edited, &t, &pilot(&scope()))),
        ["ml_dsa_65_signature_over_bundle"]
    );
}

fn with_gate(gate: &str) -> (Value, TrustSet) {
    resign(&load("verify/good/aegis-run.json"), |b| {
        set(&b, "mutation_gate", j(gate))
    })
}
fn policy(f: impl FnOnce(&mut BundlePolicy)) -> BundlePolicy {
    let mut p = BundlePolicy::default();
    f(&mut p);
    p
}

#[test]
fn mutation_score_matches_the_reference_formula() {
    let g = |t: &str| mutation_score(Some(&j(t)));
    assert_eq!(
        g(r#"{"killed":9,"total_mutants":10,"equivalent_mutants":["a"]}"#),
        Some(1.0)
    );
    assert_eq!(g(r#"{"killed":3,"total_mutants":4}"#), Some(0.75));
    assert_eq!(
        g(r#"{"killed":3,"total_mutants":4,"equivalent_mutants":null}"#),
        Some(0.75)
    );
    for bad in [
        r#"{"killed":1,"total_mutants":1,"equivalent_mutants":["a"]}"#, // no judged mutants
        r#"{"killed":5,"total_mutants":4}"#,                            // more kills than judged
        r#"{"killed":-1,"total_mutants":4}"#,
        r#"{"killed":3.0,"total_mutants":4}"#, // not a JSON integer (stricter than int())
        r#"{"total_mutants":4}"#,
        r#"{"killed":3,"total_mutants":4,"equivalent_mutants":"ab"}"#,
        "null",
    ] {
        assert_eq!(g(bad), None, "{bad}");
    }
    // existing fixtures: kill counts give the same values as their kill_rate
    let rate = |f: &str| mutation_score(load(f).get("bundle").unwrap().get("mutation_gate"));
    assert_eq!(rate("run-hold.json"), Some(2.0 / 3.0));
    assert_eq!(rate("run-canonical-stress.json"), Some(6.0 / 7.0));
}

#[test]
fn relying_party_policy_flags() {
    let gate = r#"{"killed":8,"total_mutants":10,"equivalent_mutants":[{"id":"m1","why":"x"}],"passed":true}"#;
    let (d, t) = with_gate(gate); // judged 9, score 8/9, 1 equivalent
    let check = |p: BundlePolicy| failed(&verify_bundle_value(&d, &t, &p));
    assert!(check(policy(|p| p.min_mutation_score = Some(0.88))).is_empty());
    assert_eq!(
        check(policy(|p| p.min_mutation_score = Some(0.9))),
        ["policy_mutation_score"]
    );
    assert!(check(policy(|p| p.min_mutants = Some(9))).is_empty());
    assert_eq!(
        check(policy(|p| p.min_mutants = Some(10))),
        ["policy_min_mutants"]
    );
    assert!(check(policy(|p| p.max_equivalent = Some(1))).is_empty());
    assert_eq!(
        check(policy(|p| p.max_equivalent = Some(0))),
        ["policy_max_equivalent"]
    );

    // a bundle without a usable gate fails every mutation policy
    for g in ["null", r#"{"passed":true}"#] {
        let (d, t) = with_gate(g);
        let all = policy(|p| {
            p.min_mutation_score = Some(0.0);
            p.min_mutants = Some(0);
            p.max_equivalent = Some(100);
        });
        let f = failed(&verify_bundle_value(&d, &t, &all));
        let want: &[&str] = if g == "null" {
            &[
                "policy_mutation_score",
                "policy_max_equivalent",
                "policy_min_mutants",
            ]
        } else {
            // a gate object with no list has 0 equivalents (as in the reference)
            &["policy_mutation_score", "policy_min_mutants"]
        };
        assert_eq!(f, want, "{g}");
    }

    // the unsigned top-level copy is never consulted
    let mut run = obj(&load("verify/good/aegis-run.json"));
    run.insert(
        "mutation_gate".into(),
        j(r#"{"killed":100,"total_mutants":100}"#),
    );
    let (d, t) = resign(&Value::Object(run), |b| {
        set(&b, "mutation_gate", j(r#"{"killed":1,"total_mutants":4}"#))
    });
    assert_eq!(
        failed(&verify_bundle_value(
            &d,
            &t,
            &policy(|p| p.min_mutation_score = Some(0.5))
        )),
        ["policy_mutation_score"]
    );
}

#[test]
fn base_commit_policy() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let (d, t) = resign(&load("verify/good/aegis-run.json"), |b| {
        set_path(&b, &["subject", "base", "git_commit"], s(sha))
    });
    let check = |want: &str| {
        failed(&verify_bundle_value(
            &d,
            &t,
            &policy(|p| p.base_commit = Some(want.into())),
        ))
    };
    assert!(check("0123456").is_empty());
    assert!(check(sha).is_empty());
    assert_eq!(check("0123457"), ["policy_base_commit"]);
    assert_eq!(
        check("012345"),
        ["policy_base_commit"],
        "fewer than 7 characters never match"
    );
    // null git_commit (not a git root) and format 1.0 bundles (no subject) fail
    let r = verify_bundle_value(
        &load("verify/good/aegis-run.json"),
        &signer(),
        &policy(|p| p.base_commit = Some("0123456".into())),
    );
    assert_eq!(failed(&r), ["policy_base_commit"]);
    let r = verify_bundle_value(
        &load("run-ship.json"),
        &bundle_trust(),
        &policy(|p| p.base_commit = Some("0123456".into())),
    );
    assert_eq!(failed(&r), ["policy_base_commit"]);
}

#[test]
fn companion_findings_with_null_pattern_verify() {
    // Scopes with `companions: true` (pilot-v2, qualification-v1) add companion findings:
    // role "companion", pattern null, rule copied from the inventory finding.
    let good = load("verify/good/aegis-run.json");
    let el = good.get("bundle").unwrap().get("eligibility").unwrap();
    let taken: Vec<&str> = el
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.get("id").unwrap().as_str().unwrap())
        .collect();
    let inv = good
        .get("inventory")
        .unwrap()
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap();
    let extra = inv
        .iter()
        .find(|f| !taken.contains(&f.get("id").unwrap().as_str().unwrap()))
        .unwrap();
    let companion = j(&format!(
        r#"{{"id":"{}","rule":"{}","pattern":null,"role":"companion"}}"#,
        extra.get("id").unwrap().as_str().unwrap(),
        extra.get("rule").unwrap().as_str().unwrap()
    ));
    let (d, t) = resign(&good, |b| {
        let mut f = b
            .get("eligibility")
            .unwrap()
            .get("findings")
            .unwrap()
            .as_array()
            .unwrap()
            .to_vec();
        f.push(companion);
        set_path(&b, &["eligibility", "findings"], Value::Array(f))
    });
    let r = verify_bundle_value(&d, &t, &pilot(&scope()));
    assert!(r.ok, "{:?}", failed(&r));
}
