//! Bundle formats 1.3 (signed `rollout`) and 1.4 (signed `baseline_failures`), plus the real
//! airlock 1.3 SHIP bundle. Fixtures come from fixtures/generate_v13_v14.py; the airlock bundle is
//! copied from the engine's docs/demo/airlock-hold-policy.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::TrustSet;
use aegis_attest_core::crypto::{b64encode, fingerprint};
use aegis_attest_core::json::Value;
use aegis_attest_core::verify::{
    BundlePolicy, Report, RolloutRequirement, bundle_body, bundle_signing_message, verify_bundle,
    verify_bundle_value,
};

const V13: &str = "run-remediate-v13.json";
const V13_STAGED: &str = "run-remediate-v13-staged.json";
const V14: &str = "run-remediate-v14.json";
const AIRLOCK: &str = "real-airlock-v13-wi-8844c294.json";
const AIRLOCK_SCOPE: &str = "c078c8fa842a01b16129036b6a14551db92cba39dffe8dbbb332b8dac5b888a1";

fn t13() -> TrustSet {
    trust(&["bundle_v13_ml_dsa_65"])
}
fn rollout(r: RolloutRequirement) -> BundlePolicy {
    BundlePolicy {
        require_rollout: Some(r),
        ..BundlePolicy::default()
    }
}
fn cap(n: u64) -> BundlePolicy {
    BundlePolicy {
        max_baseline_failures: Some(n),
        ..BundlePolicy::default()
    }
}
fn any() -> BundlePolicy {
    BundlePolicy {
        any_verdict: true,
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
fn names(v: &[(&'static str, bool)]) -> Vec<&'static str> {
    v.iter().map(|(k, _)| *k).collect()
}
fn verify_file(f: &str, p: &BundlePolicy) -> Report {
    verify_bundle(&bytes(f), &t13(), p)
}

/// Edit the signed body, then re-sign it with a test key pinned in the returned trust set.
fn resign(doc: &Value, edit: impl FnOnce(Value) -> Value) -> (Value, TrustSet) {
    use ml_dsa::{MlDsa65, SigningKey};
    let sk = SigningKey::<MlDsa65>::from_seed(&[13u8; 32].into());
    let vk = sk.expanded_key().verifying_key().encode().to_vec();
    let b = doc.get("bundle").unwrap();
    let body = edit(bundle_body(b.as_object().unwrap()));
    let sig = sk
        .expanded_key()
        .sign_deterministic(&bundle_signing_message(&body), b"")
        .unwrap()
        .encode()
        .to_vec();
    let mut sig_obj = obj(b.get("signature").unwrap());
    sig_obj.insert("signature_b64".into(), s(&b64encode(&sig)));
    sig_obj.insert("public_key_b64".into(), s(&b64encode(&vk)));
    let mut nb = obj(&body);
    nb.insert("signature".into(), Value::Object(sig_obj));
    let mut t = TrustSet::new();
    t.add(&fingerprint(&vk)).unwrap();
    (set(doc, "bundle", Value::Object(nb)), t)
}

const AUTH: &[&str] = &[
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
    "eligibility_policy_matches_subject",
    "eligibility_has_findings",
    "eligibility_findings_in_inventory",
    "policy_hash_matches",
    "scope_hash_matches",
];

#[test]
fn v13_cutover_and_staged_verify_byte_for_byte_with_the_v12_checks() {
    for (f, strategy) in [(V13, "cutover"), (V13_STAGED, "staged")] {
        let doc = load(f);
        let b = doc.get("bundle").unwrap();
        assert_eq!(b.get("bundle_version").unwrap().as_str(), Some("1.3"));
        assert_eq!(
            b.get("rollout").unwrap().get("strategy").unwrap().as_str(),
            Some(strategy)
        );
        let r = verify_file(f, &BundlePolicy::default());
        assert!(r.ok, "{f}: {r:?}");
        assert_eq!(r.verdict.as_deref(), Some("SHIP"));
        assert_eq!(names(&r.checks), AUTH, "{f}");
        assert_eq!(
            names(&r.policy),
            ["scope_not_overridden", "verdict_is_ship"],
            "{f}"
        );
    }
    let staged = load(V13_STAGED);
    let ro = staged.get("bundle").unwrap().get("rollout").unwrap();
    assert_eq!(
        ro.get("protection_at_default").unwrap().as_str(),
        Some("none")
    );
    assert_eq!(ro.get("default").unwrap().as_str(), Some("accept-both"));
}

#[test]
fn v14_verifies_byte_for_byte_only_when_the_cap_allows_it() {
    let doc = load(V14);
    let bf = doc.get("bundle").unwrap().get("baseline_failures").unwrap();
    assert_eq!(
        doc.get("bundle")
            .unwrap()
            .get("bundle_version")
            .unwrap()
            .as_str(),
        Some("1.4")
    );
    assert_eq!(bf.get("count"), Some(&Value::Int("2".into())));
    // default cap 0: authentic, but the relying party has not opted in
    let r = verify_file(V14, &BundlePolicy::default());
    assert!(r.authentic && !r.ok, "{r:?}");
    assert_eq!(failed(&r), ["policy_baseline_failures"]);
    let mut want = AUTH.to_vec();
    want.push("baseline_failures_well_formed");
    assert_eq!(names(&r.checks), want);
    assert!(!verify_file(V14, &cap(0)).ok);
    assert!(!verify_file(V14, &cap(1)).ok);
    for n in [2, 3, 1000] {
        let r = verify_file(V14, &cap(n));
        assert!(r.ok, "cap {n}: {r:?}");
        assert_eq!(
            names(&r.policy),
            [
                "scope_not_overridden",
                "verdict_is_ship",
                "policy_baseline_failures"
            ]
        );
    }
    // other bundles ignore the cap: a 1.3 bundle counts as 0 tolerated failures
    let r = verify_file(V13, &cap(3));
    assert!(r.ok);
    assert!(r.policy.contains(&("policy_baseline_failures", true)));
    let r = verify_file(V13, &BundlePolicy::default());
    assert!(!names(&r.policy).contains(&"policy_baseline_failures"));
}

#[test]
fn airlock_real_ship_verifies_with_trust_and_require_scope() {
    let t = trust(&["real_airlock_v13_ml_dsa_65"]);
    let p = BundlePolicy {
        require_scope: Some(AIRLOCK_SCOPE.into()),
        ..BundlePolicy::default()
    };
    let r = verify_bundle(&bytes(AIRLOCK), &t, &p);
    assert!(r.ok, "{r:?}");
    assert_eq!(r.verdict.as_deref(), Some("SHIP"));
    assert!(r.policy.contains(&("required_scope_matches", true)));
    // staged rollout: the demo is a staged Python item
    let p = BundlePolicy {
        require_rollout: Some(RolloutRequirement::Staged),
        ..p
    };
    assert!(verify_bundle(&bytes(AIRLOCK), &t, &p).ok);
    let p = BundlePolicy {
        require_rollout: Some(RolloutRequirement::Cutover),
        ..p
    };
    assert_eq!(
        failed(&verify_bundle(&bytes(AIRLOCK), &t, &p)),
        ["policy_rollout"]
    );
    // pinning the wrong signer fails
    assert!(!verify_bundle(&bytes(AIRLOCK), &t13(), &BundlePolicy::default()).ok);
    // the pilot scope hash in the generated fixtures is the same scope
    assert_eq!(fp("pilot_scope_v13_sha3"), AIRLOCK_SCOPE);
}

#[test]
fn rollout_requirement_passes_and_fails() {
    use RolloutRequirement::{Any, Cutover, Staged};
    for f in [V13, V13_STAGED, V14] {
        let doc = load(f);
        let strategy = doc
            .get("bundle")
            .unwrap()
            .get("rollout")
            .unwrap()
            .get("strategy")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        for want in [Staged, Cutover, Any] {
            let mut p = rollout(want);
            p.max_baseline_failures = Some(5);
            let r = verify_file(f, &p);
            let expect = match want {
                Any => true,
                Staged => strategy == "staged",
                Cutover => strategy == "cutover",
            };
            assert_eq!(r.ok, expect, "{f} {want:?}");
            if !expect {
                assert_eq!(failed(&r), ["policy_rollout"], "{f} {want:?}");
            } else {
                assert!(r.policy.contains(&("policy_rollout", true)));
            }
        }
    }
    // a bundle older than 1.3 fails only this check
    let t = trust(&["bundle_v12_ml_dsa_65"]);
    for want in [Staged, Cutover, Any] {
        let r = verify_bundle(&bytes("run-remediate-v12.json"), &t, &rollout(want));
        assert!(r.authentic && !r.ok, "{want:?}");
        assert_eq!(failed(&r), ["policy_rollout"]);
    }
    // without the flag, no rollout check is evaluated
    assert!(!names(&verify_file(V13, &BundlePolicy::default()).policy).contains(&"policy_rollout"));
}

#[test]
fn resigned_rollout_edits_fail_policy_rollout_only() {
    use RolloutRequirement::{Any, Cutover, Staged};
    for (f, label, want_fail) in [
        (
            "run-remediate-v13-rollout-removed.json",
            "removed",
            [Staged, Cutover, Any],
        ),
        (
            "run-remediate-v13-rollout-bogus.json",
            "bogus strategy",
            [Staged, Cutover, Any],
        ),
    ] {
        // authentic and acceptable when the relying party does not ask for a rollout
        assert!(verify_file(f, &BundlePolicy::default()).ok, "{label}");
        for want in want_fail {
            let r = verify_file(f, &rollout(want));
            assert!(r.authentic && !r.ok, "{label} {want:?}");
            assert_eq!(failed(&r), ["policy_rollout"], "{label} {want:?}");
        }
    }
    // the same edits made by this test, with a test key
    let doc = load(V13);
    for (label, edit) in [
        (
            "strategy staged without staged fields",
            Box::new(|b: Value| set_path(&b, &["rollout", "strategy"], s("staged")))
                as Box<dyn Fn(Value) -> Value>,
        ),
        (
            "rollout null",
            Box::new(|b| set(&b, "rollout", Value::Null)),
        ),
        (
            "rollout string",
            Box::new(|b| set(&b, "rollout", s("cutover"))),
        ),
        (
            "strategy non-string",
            Box::new(|b| set_path(&b, &["rollout", "strategy"], Value::Bool(true))),
        ),
    ] {
        let (d, t) = resign(&doc, edit);
        // `strategy: "staged"` alone is still a staged strategy for the reference verifier
        let want_ok = label == "strategy staged without staged fields";
        let r = verify_bundle_value(&d, &t, &rollout(Staged));
        assert_eq!(r.ok, want_ok, "{label}: {r:?}");
        let r = verify_bundle_value(&d, &t, &rollout(Any));
        assert_eq!(r.ok, want_ok, "{label}");
        let r = verify_bundle_value(&d, &t, &rollout(Cutover));
        assert!(!r.ok, "{label}");
    }
}

#[test]
fn rollout_is_signed_an_unsigned_edit_breaks_the_signature() {
    let doc = load(V13_STAGED);
    let t = t13();
    for edited in [
        set_path(
            &doc,
            &["bundle", "rollout", "protection_at_default"],
            s("full"),
        ),
        set_path(&doc, &["bundle", "rollout", "strategy"], s("cutover")),
        set_path(&doc, &["bundle", "rollout", "default"], s("hybrid-only")),
    ] {
        let r = verify_bundle_value(&edited, &t, &BundlePolicy::default());
        assert!(!r.ok);
        assert_eq!(failed(&r), ["ml_dsa_65_signature_over_bundle"]);
    }
    let mut m = obj(doc.get("bundle").unwrap());
    m.remove("rollout");
    let r = verify_bundle_value(
        &set(&doc, "bundle", Value::Object(m)),
        &t,
        &BundlePolicy::default(),
    );
    assert_eq!(failed(&r), ["ml_dsa_65_signature_over_bundle"]);
}

#[test]
fn malformed_baseline_failures_fail_well_formed_and_the_policy_whatever_the_cap() {
    let both: &[&str] = &["baseline_failures_well_formed", "policy_baseline_failures"];
    for f in [
        "run-remediate-v14-as-v13.json",
        "run-remediate-v13-baseline-field.json",
        "run-remediate-v12-baseline-field.json",
        "run-remediate-v14-bad-sha3.json",
        "run-remediate-v14-unsorted.json",
        "run-remediate-v14-duplicate-tests.json",
        "run-remediate-v14-count-mismatch.json",
        "run-remediate-v14-empty.json",
        "run-remediate-v14-missing-field.json",
        "run-remediate-v14-count-float.json",
        "run-remediate-v14-count-bool.json",
        "run-remediate-v14-sha3-upper.json",
        "run-remediate-v14-tests-non-string.json",
    ] {
        for n in [0, 5, 1_000_000] {
            let r = verify_file(f, &cap(n));
            assert!(!r.ok, "{f} cap {n}");
            assert_eq!(failed(&r), both, "{f} cap {n}");
        }
    }
    // a 1.4 bundle without rollout is not caught by the baseline checks, only by --require-rollout
    let r = verify_file("run-remediate-v14-no-rollout.json", &cap(5));
    assert!(r.ok, "{r:?}");
    let mut p = rollout(RolloutRequirement::Any);
    p.max_baseline_failures = Some(5);
    assert_eq!(
        failed(&verify_file("run-remediate-v14-no-rollout.json", &p)),
        ["policy_rollout"]
    );
}

#[test]
fn baseline_failures_field_under_a_non_1_4_version_is_malformed() {
    // well-formed content under 1.2 / 1.3 is still malformed: the field belongs to 1.4 only
    let r = verify_file("run-remediate-v13-baseline-field.json", &cap(9));
    assert!(!r.authentic && !r.ok);
    assert_eq!(
        failed(&r),
        ["baseline_failures_well_formed", "policy_baseline_failures"]
    );
    let r = verify_file("run-remediate-v12-baseline-field.json", &cap(9));
    assert_eq!(
        failed(&r),
        ["baseline_failures_well_formed", "policy_baseline_failures"]
    );
    // even with no cap flag at all
    let r = verify_file(
        "run-remediate-v13-baseline-field.json",
        &BundlePolicy::default(),
    );
    assert_eq!(
        failed(&r),
        ["baseline_failures_well_formed", "policy_baseline_failures"]
    );
    // and re-signed under a test key (the field present but null / empty object)
    let doc = load(V13);
    for v in [
        Value::Null,
        Value::Object(Default::default()),
        Value::Array(vec![]),
    ] {
        let (d, t) = resign(&doc, |b| set(&b, "baseline_failures", v.clone()));
        let r = verify_bundle_value(&d, &t, &cap(5));
        assert_eq!(
            failed(&r),
            ["baseline_failures_well_formed", "policy_baseline_failures"],
            "{v:?}"
        );
    }
}

#[test]
fn v14_field_level_malformations_are_each_rejected() {
    let doc = load(V14);
    let tests0 = "tests/test_known_broken.py::test_known_broken_one";
    type Edit = Box<dyn Fn(Value) -> Value>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "count float",
            Box::new(|b| set_path(&b, &["baseline_failures", "count"], Value::Float(2.0))),
        ),
        (
            "count bool",
            Box::new(|b| set_path(&b, &["baseline_failures", "count"], Value::Bool(true))),
        ),
        (
            "count string",
            Box::new(|b| set_path(&b, &["baseline_failures", "count"], s("2"))),
        ),
        (
            "count zero",
            Box::new(|b| set_path(&b, &["baseline_failures", "count"], Value::Int("0".into()))),
        ),
        (
            "sha3 upper-case",
            Box::new(|b| {
                let h = b
                    .get("baseline_failures")
                    .unwrap()
                    .get("sha3")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_uppercase();
                set_path(&b, &["baseline_failures", "sha3"], s(&h))
            }),
        ),
        (
            "sha3 missing",
            Box::new(|b| {
                set(&b, "baseline_failures", {
                    let mut m = obj(b.get("baseline_failures").unwrap());
                    m.remove("sha3");
                    Value::Object(m)
                })
            }),
        ),
        (
            "tests non-string member",
            Box::new(|b| {
                set_path(
                    &b,
                    &["baseline_failures", "tests"],
                    Value::Array(vec![s(tests0), Value::Int("1".into())]),
                )
            }),
        ),
        (
            "tests not an array",
            Box::new(|b| set_path(&b, &["baseline_failures", "tests"], s(tests0))),
        ),
        (
            "tests empty",
            Box::new(|b| set_path(&b, &["baseline_failures", "tests"], Value::Array(vec![]))),
        ),
    ];
    for (label, edit) in cases {
        let (d, t) = resign(&doc, edit);
        let r = verify_bundle_value(&d, &t, &cap(9));
        assert!(!r.ok, "{label}");
        assert_eq!(
            failed(&r),
            ["baseline_failures_well_formed", "policy_baseline_failures"],
            "{label}"
        );
    }
    // control: a test key re-sign without an edit verifies at cap >= 2
    let (d, t) = resign(&doc, |b| b);
    assert!(verify_bundle_value(&d, &t, &cap(2)).ok);
    assert!(!verify_bundle_value(&d, &t, &cap(1)).ok);
}

#[test]
fn v14_with_a_valid_list_of_other_ids_verifies_against_the_cap() {
    // the hash binds canonical_json(tests): a non-ASCII id must hash like the reference (UTF-8, unescaped)
    use aegis_attest_core::merkle::sha3_hex;
    let doc = load(V14);
    let tests = Value::Array(vec![
        s("tests/a b.py::test_é[x y]"),
        s("tests/z.py::test_\u{1F600}"),
    ]);
    let sha = sha3_hex(&tests.canonical());
    let bf = Value::Object(
        [
            ("count".to_string(), Value::Int("2".into())),
            ("tests".to_string(), tests),
            ("sha3".to_string(), s(&sha)),
        ]
        .into_iter()
        .collect(),
    );
    let (d, t) = resign(&doc, |b| set(&b, "baseline_failures", bf.clone()));
    assert!(verify_bundle_value(&d, &t, &cap(2)).ok);
    assert!(!verify_bundle_value(&d, &t, &cap(1)).ok);
    assert!(!verify_bundle_value(&d, &t, &BundlePolicy::default()).ok);
}

#[test]
fn engine_made_unicode_ids_hash_like_the_reference() {
    let f = "run-remediate-v14-unicode-ids.json";
    let doc = load(f);
    let n = doc
        .get("bundle")
        .unwrap()
        .get("baseline_failures")
        .unwrap()
        .get("tests")
        .unwrap();
    assert_eq!(n.as_array().unwrap().len(), 4);
    assert!(!verify_file(f, &BundlePolicy::default()).ok);
    assert!(!verify_file(f, &cap(3)).ok);
    let r = verify_file(f, &cap(4));
    assert!(r.ok, "{r:?}");
}

#[test]
fn unknown_versions_still_fail_and_version_relabels_are_caught() {
    let r = verify_bundle(
        &bytes("run-remediate-v16-unknown-version.json"),
        &trust(&["bundle_v15_ml_dsa_65"]),
        &any(),
    );
    assert!(!r.ok);
    let f = failed(&r);
    assert!(
        f.contains(&"known_bundle_version") && f.contains(&"format_supported"),
        "{f:?}"
    );
    for v in ["1.6", "2.0", "1.3 ", "1.4.0", ""] {
        let doc = load(V13);
        let (d, t) = resign(&doc, |b| set(&b, "bundle_version", s(v)));
        let r = verify_bundle_value(&d, &t, &any());
        assert!(!r.ok, "{v:?}");
        assert!(failed(&r).contains(&"known_bundle_version"), "{v:?}");
    }
    // relabelling the 1.3 body as 1.2 or 1.1 (a downgrade) fails the signature/leaf checks it is built on
    let doc = load(V13);
    for v in ["1.0", "1.1", "1.2"] {
        let r = verify_bundle_value(
            &set_path(&doc, &["bundle", "bundle_version"], s(v)),
            &t13(),
            &any(),
        );
        assert!(!r.ok, "{v}");
        assert!(failed(&r).contains(&"ml_dsa_65_signature_over_bundle"));
    }
}

#[test]
fn eligibility_checks_apply_to_13_and_14_and_scope_pins_work() {
    for f in [V13, V13_STAGED, V14] {
        let doc = load(f);
        let (d, t) = resign(&doc, |b| {
            set_path(&b, &["eligibility", "policy", "sha3"], s(&"0".repeat(64)))
        });
        let r = verify_bundle_value(&d, &t, &cap(5));
        assert_eq!(failed(&r), ["policy_hash_matches"], "{f}");
        let (d, t) = resign(&doc, |b| {
            set_path(&b, &["eligibility", "scope", "override"], Value::Bool(true))
        });
        let r = verify_bundle_value(&d, &t, &cap(5));
        assert_eq!(failed(&r), ["scope_not_overridden"], "{f}");
        let allow = BundlePolicy {
            allow_scope_override: true,
            max_baseline_failures: Some(5),
            ..BundlePolicy::default()
        };
        assert!(verify_bundle_value(&d, &t, &allow).ok, "{f}");
    }
    let p = |sha: String| BundlePolicy {
        require_scope: Some(sha),
        max_baseline_failures: Some(5),
        ..BundlePolicy::default()
    };
    assert!(verify_file(V13, &p(fp("pilot_scope_v13_sha3"))).ok);
    assert!(verify_file(V13_STAGED, &p(fp("pilot_scope_v13_sha3"))).ok);
    assert!(verify_file(V14, &p(fp("qualification_scope_v13_sha3"))).ok);
    assert_eq!(
        failed(&verify_file(V14, &p(fp("pilot_scope_v13_sha3")))),
        ["required_scope_matches"]
    );
}
