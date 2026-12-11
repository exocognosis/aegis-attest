//! Bundle format 1.2 (eligibility): signed finding ids, policy hash, pilot scope hash
//! and scope override. Fixtures come from fixtures/generate_v12.py (engine 35e983f).
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::TrustSet;
use aegis_attest_core::crypto::{b64encode, fingerprint};
use aegis_attest_core::json::{self, Value};
use aegis_attest_core::verify::{
    BundlePolicy, Report, bundle_body, bundle_signing_message, verify_bundle, verify_bundle_value,
};

const RUN: &str = "run-remediate-v12.json";
const OVERRIDE: &str = "run-remediate-v12-override.json";
const ALL_BITS: &[u32] = &[0, 1, 2, 3, 4, 5, 6];

fn any() -> BundlePolicy {
    BundlePolicy {
        any_verdict: true,
        ..BundlePolicy::default()
    }
}
fn v12_trust() -> TrustSet {
    trust(&["bundle_v12_ml_dsa_65"])
}
fn verify_with(doc: &Value, t: &TrustSet, p: &BundlePolicy) -> Report {
    verify_bundle_value(doc, t, p)
}
fn verify(doc: &Value) -> Report {
    verify_with(doc, &v12_trust(), &any())
}
fn failed(r: &Report) -> Vec<&'static str> {
    r.checks
        .iter()
        .chain(&r.policy)
        .filter(|(_, ok)| !ok)
        .map(|(k, _)| *k)
        .collect()
}
fn pilot() -> String {
    fp("pilot_scope_v12_sha3")
}
fn scoped(sha3: &str) -> BundlePolicy {
    BundlePolicy {
        require_scope: Some(sha3.into()),
        ..BundlePolicy::default()
    }
}

/// Edit the signed body, then re-sign it with a test key that is pinned in the returned
/// trust set, so only the semantic 1.2 checks can catch the edit.
fn resign(doc: &Value, edit: impl FnOnce(Value) -> Value) -> (Value, TrustSet) {
    use ml_dsa::{MlDsa65, SigningKey};
    let sk = SigningKey::<MlDsa65>::from_seed(&[12u8; 32].into());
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

#[test]
fn v12_run_record_verifies_byte_for_byte_under_default_policy() {
    let r = verify_bundle(&bytes(RUN), &v12_trust(), &BundlePolicy::default());
    assert!(r.ok, "{r:?}");
    assert_eq!(r.verdict.as_deref(), Some("SHIP"));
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
            "eligibility_policy_matches_subject",
            "eligibility_has_findings",
            "eligibility_findings_in_inventory",
            "policy_hash_matches",
            "scope_hash_matches",
        ]
    );
    assert_eq!(
        r.policy.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        ["scope_not_overridden", "verdict_is_ship"]
    );
    // the bare bundle (no run record) still verifies on its signature alone
    let bare = load(RUN).get("bundle").unwrap().clone();
    assert!(verify(&bare).ok);
}

#[test]
fn v12_fixture_shape_matches_the_spec() {
    let doc = load(RUN);
    let b = doc.get("bundle").unwrap();
    assert_eq!(b.get("bundle_version").unwrap().as_str(), Some("1.2"));
    let el = b.get("eligibility").unwrap();
    let ids: Vec<&str> = el
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.get("id").unwrap().as_str().unwrap())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "eligibility findings are sorted by id");
    assert!(ids.iter().all(|i| i.starts_with("F1-") && i.len() == 35));
    for f in doc
        .get("inventory")
        .unwrap()
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()
    {
        assert!(
            f.get("id").unwrap().as_str().unwrap().starts_with("F1-"),
            "every leaf finding carries an id"
        );
    }
    assert_eq!(
        el.get("scope").unwrap().get("sha3").unwrap().as_str(),
        Some(pilot().as_str())
    );
    assert_eq!(
        el.get("scope").unwrap().get("override"),
        Some(&Value::Bool(false))
    );
}

#[test]
fn require_scope_accepts_only_v12_under_that_scope() {
    assert!(verify_with(&load(RUN), &v12_trust(), &scoped(&pilot())).ok);
    assert!(verify_with(&load(RUN), &v12_trust(), &scoped(&pilot().to_uppercase())).ok);
    let r = verify_with(&load(RUN), &v12_trust(), &scoped(&"ab".repeat(32)));
    assert!(
        !r.ok && failed(&r) == ["required_scope_matches"],
        "{:?}",
        failed(&r)
    );
    // 1.0 and 1.1 bundles cannot stand in for a scoped run
    let r = verify_with(
        &load("run-remediate-v11.json"),
        &trust(&["bundle_v11_ml_dsa_65"]),
        &scoped(&pilot()),
    );
    assert_eq!(failed(&r), ["required_scope_matches"]);
    let r = verify_with(&load("run-ship.json"), &bundle_trust(), &scoped(&pilot()));
    assert_eq!(failed(&r), ["required_scope_matches"]);
}

#[test]
fn overridden_scope_fails_unless_allowed() {
    let doc = load(OVERRIDE);
    let sc = doc
        .get("bundle")
        .unwrap()
        .get("eligibility")
        .unwrap()
        .get("scope")
        .unwrap();
    assert_eq!(sc.get("override"), Some(&Value::Bool(true)));
    assert_eq!(
        sc.get("override_reason").unwrap().as_str(),
        Some("partner approved auth/ for week 2")
    );
    let r = verify_with(&doc, &v12_trust(), &BundlePolicy::default());
    assert!(
        r.authentic,
        "the override itself is authentic and signed: {r:?}"
    );
    assert_eq!(failed(&r), ["scope_not_overridden"]);
    let allow = BundlePolicy {
        allow_scope_override: true,
        ..BundlePolicy::default()
    };
    assert!(verify_with(&doc, &v12_trust(), &allow).ok);
    // a narrowed scope never matches the published pilot hash, even when overrides are allowed
    let r = verify_with(
        &doc,
        &v12_trust(),
        &BundlePolicy {
            require_scope: Some(pilot()),
            ..allow
        },
    );
    assert_eq!(failed(&r), ["required_scope_matches"]);
}

#[test]
fn engine_resigned_fixtures_fail_exactly_the_targeted_check() {
    let t = v12_trust();
    for (f, want) in [
        (
            "run-remediate-v12-ghost-finding.json",
            &["eligibility_findings_in_inventory"][..],
        ),
        (
            "run-remediate-v12-duplicate-ids.json",
            &["eligibility_has_findings"],
        ),
        (
            "run-remediate-v12-policy-mismatch.json",
            &["eligibility_policy_matches_subject", "policy_hash_matches"],
        ),
        // (run-remediate-v12-unknown-version.json is a 1.2 body relabelled 1.3: since 1.3 became a
        // known version it is checked in `relabelled_13_body_is_a_rolloutless_13` below)
    ] {
        let r = verify_with(&load(f), &t, &any());
        assert!(!r.ok, "{f} accepted");
        assert_eq!(failed(&r), want, "{f}");
    }
}

#[test]
fn relabelled_13_body_is_a_rolloutless_13() {
    // Formerly rejected as an unknown version. Now 1.3 is known: a 1.2 body re-signed as 1.3 carries
    // no `rollout`, which is authentic and verifies unless the relying party requires a rollout.
    use aegis_attest_core::verify::RolloutRequirement;
    let f = "run-remediate-v12-unknown-version.json";
    let r = verify_with(&load(f), &v12_trust(), &any());
    assert!(r.ok, "{r:?}");
    let want = BundlePolicy {
        require_rollout: Some(RolloutRequirement::Any),
        ..any()
    };
    let r = verify_with(&load(f), &v12_trust(), &want);
    assert!(r.authentic && !r.ok);
    assert_eq!(failed(&r), ["policy_rollout"]);
}

#[test]
fn resigned_eligibility_edits_fail_their_check() {
    let doc = load(RUN);
    fn el(b: &Value) -> Value {
        b.get("eligibility").unwrap().clone()
    }
    fn finding0(b: &Value) -> Value {
        el(b).get("findings").unwrap().as_array().unwrap()[0].clone()
    }
    type Edit = Box<dyn Fn(Value) -> Value>;
    let cases: Vec<(&str, Edit, &[&str])> = vec![
        (
            "eligibility removed",
            Box::new(|b| {
                let mut m = obj(&b);
                m.remove("eligibility");
                Value::Object(m)
            }),
            &["eligibility_present"],
        ),
        (
            "eligibility not an object",
            Box::new(|b| set(&b, "eligibility", s("x"))),
            &["eligibility_present"],
        ),
        (
            "no findings",
            Box::new(|b| set_path(&b, &["eligibility", "findings"], Value::Array(vec![]))),
            &["eligibility_has_findings"],
        ),
        (
            "findings missing",
            Box::new(|b| {
                let mut e = obj(&el(&b));
                e.remove("findings");
                set(&b, "eligibility", Value::Object(e))
            }),
            &["eligibility_has_findings"],
        ),
        (
            "empty id",
            Box::new(|b| {
                let f = set(&finding0(&b), "id", s(""));
                let mut a = el(&b).get("findings").unwrap().as_array().unwrap().to_vec();
                a[0] = f;
                set_path(&b, &["eligibility", "findings"], Value::Array(a))
            }),
            &[
                "eligibility_has_findings",
                "eligibility_findings_in_inventory",
            ],
        ),
        (
            "id not a string",
            Box::new(|b| {
                let f = set(&finding0(&b), "id", Value::Int("7".into()));
                let mut a = el(&b).get("findings").unwrap().as_array().unwrap().to_vec();
                a[0] = f;
                set_path(&b, &["eligibility", "findings"], Value::Array(a))
            }),
            &[
                "eligibility_has_findings",
                "eligibility_findings_in_inventory",
            ],
        ),
        (
            "rule changed",
            Box::new(|b| {
                let f = set(&finding0(&b), "rule", s("RSA"));
                let mut a = el(&b).get("findings").unwrap().as_array().unwrap().to_vec();
                a[0] = f;
                set_path(&b, &["eligibility", "findings"], Value::Array(a))
            }),
            &["eligibility_findings_in_inventory"],
        ),
        (
            "rule missing",
            Box::new(|b| {
                let mut f = obj(&finding0(&b));
                f.remove("rule");
                let mut a = el(&b).get("findings").unwrap().as_array().unwrap().to_vec();
                a[0] = Value::Object(f);
                set_path(&b, &["eligibility", "findings"], Value::Array(a))
            }),
            &[
                "eligibility_has_findings",
                "eligibility_findings_in_inventory",
            ],
        ),
        (
            "policy id and subject both missing",
            Box::new(|b| {
                let b = set_path(&b, &["eligibility", "policy", "id"], Value::Null);
                set_path(&b, &["subject", "policy"], Value::Null)
            }),
            &["eligibility_policy_matches_subject", "policy_hash_matches"],
        ),
        (
            "subject.policy changed",
            Box::new(|b| set_path(&b, &["subject", "policy"], s("RSA -> ML-DSA"))),
            &["eligibility_policy_matches_subject"],
        ),
        (
            "policy sha3 changed",
            Box::new(|b| set_path(&b, &["eligibility", "policy", "sha3"], s(&"0".repeat(64)))),
            &["policy_hash_matches"],
        ),
        (
            "policy language changed",
            Box::new(|b| set_path(&b, &["eligibility", "policy", "language"], s("Go"))),
            &["policy_hash_matches"],
        ),
        (
            "scope sha3 changed",
            Box::new(|b| set_path(&b, &["eligibility", "scope", "sha3"], s(&"0".repeat(64)))),
            &["scope_hash_matches"],
        ),
        (
            "scope id changed",
            Box::new(|b| set_path(&b, &["eligibility", "scope", "id"], s("other-pilot"))),
            &["scope_hash_matches"],
        ),
        (
            "scope version changed",
            Box::new(|b| set_path(&b, &["eligibility", "scope", "version"], s("2"))),
            &["scope_hash_matches"],
        ),
        (
            "override true",
            Box::new(|b| set_path(&b, &["eligibility", "scope", "override"], Value::Bool(true))),
            &["scope_not_overridden"],
        ),
        (
            "override non-bool fails closed",
            Box::new(|b| set_path(&b, &["eligibility", "scope", "override"], s("false"))),
            &["scope_not_overridden"],
        ),
        (
            "version 1.5",
            Box::new(|b| set(&b, "bundle_version", s("1.5"))),
            &[
                "known_bundle_version",
                "format_supported",
                "merkle_root_recomputed_matches",
                "leaf_count_matches",
            ],
        ),
    ];
    let default = BundlePolicy::default();
    for (label, edit, want) in cases {
        let (d, t) = resign(&doc, edit);
        let r = verify_with(&d, &t, &default);
        assert!(!r.ok, "{label}: accepted");
        assert_eq!(failed(&r), want, "{label}");
    }
    // control: re-signing without an edit verifies under the test key
    let (d, t) = resign(&doc, |b| b);
    assert!(verify_with(&d, &t, &default).ok);
}

#[test]
fn run_record_tampering_fails_its_check() {
    let doc = load(RUN);
    let mut tally = Tally::new("v12 run record");
    let def = doc.get("policy_definition").unwrap();
    for (label, m) in mutations(def, &[0, 5]) {
        let r = verify(&set(&doc, "policy_definition", m));
        tally.expect_rejected(format!("policy_definition {label}"), r.ok);
        assert_eq!(failed(&r), ["policy_hash_matches"], "{label}");
    }
    let sd = doc.get("scope_document").unwrap();
    for (label, m) in mutations(sd, &[0, 5]) {
        let r = verify(&set(&doc, "scope_document", m));
        tally.expect_rejected(format!("scope_document {label}"), r.ok);
        assert_eq!(failed(&r), ["scope_hash_matches"], "{label}");
    }
    tally.assert_all_rejected();

    // an eligible finding's id or rule changed in the inventory: hashes and eligibility all fail
    let eligible = doc
        .get("bundle")
        .unwrap()
        .get("eligibility")
        .unwrap()
        .get("findings")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let inv = doc.get("inventory").unwrap();
    let findings = inv.get("findings").unwrap().as_array().unwrap().to_vec();
    let i = findings
        .iter()
        .position(|f| f.get("id").unwrap().as_str() == Some(&eligible))
        .unwrap();
    for (field, val) in [
        ("id", s("F1-ffffffffffffffffffffffffffffffff")),
        ("rule", s("RSA")),
    ] {
        let mut f2 = findings.clone();
        f2[i] = set(&f2[i], field, val);
        let r = verify(&set_path(
            &doc,
            &["inventory", "findings"],
            Value::Array(f2),
        ));
        assert_eq!(
            failed(&r),
            [
                "inventory_hash_matches",
                "merkle_root_recomputed_matches",
                "eligibility_findings_in_inventory"
            ],
            "{field}"
        );
    }
    // the inventory has two findings with an eligible id: ambiguous, rejected
    let mut f2 = findings.clone();
    let j = (i + 1) % f2.len();
    f2[j] = set(&f2[j], "id", s(&eligible));
    let r = verify(&set_path(
        &doc,
        &["inventory", "findings"],
        Value::Array(f2),
    ));
    assert!(failed(&r).contains(&"eligibility_findings_in_inventory"));
}

#[test]
fn every_signed_v12_body_leaf_mutation_is_rejected() {
    let doc = load(RUN);
    let b = doc.get("bundle").unwrap();
    let sig = b.get("signature").unwrap().clone();
    let mut tally = Tally::new("v12 signed body leaves (incl. eligibility)");
    for (label, m) in mutations(&bundle_body(b.as_object().unwrap()), ALL_BITS) {
        let mut nb = obj(&m);
        nb.insert("signature".into(), sig.clone());
        let r = verify(&set(&doc, "bundle", Value::Object(nb)));
        tally.expect_rejected(format!("body {label}"), r.ok);
        assert!(
            failed(&r).contains(&"ml_dsa_65_signature_over_bundle"),
            "{label}"
        );
    }
    tally.assert_all_rejected();
}

#[test]
fn v12_policy_and_scope_parse_through_strict_json() {
    // policy_definition and scope_document must be canonicalized exactly like Python
    let doc = load(RUN);
    for part in ["policy_definition", "scope_document"] {
        let v = doc.get(part).unwrap();
        assert_eq!(
            json::parse(&v.canonical()).unwrap(),
            *v,
            "{part} round-trips"
        );
    }
}
