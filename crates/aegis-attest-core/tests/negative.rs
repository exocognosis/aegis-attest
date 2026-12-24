//! Negative suite: every tampered input must be rejected (100%).
//! Mutations are applied at the JSON value level and re-serialized, so an
//! equivalent re-encoding (e.g. `é` vs a raw `é`) is never counted as tamper.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::crypto::{b64decode, b64encode, fingerprint};
use aegis_attest_core::json::Value;
use aegis_attest_core::verify::{
    BundlePolicy, anchor_payload, bundle_body, bundle_signing_message, verify_anchor_value,
    verify_bundle_value,
};
use aegis_attest_core::{TrustSet, merkle};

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

fn bundle_ok(doc: &Value, t: &TrustSet) -> bool {
    verify_bundle_value(doc, t, &ANY).ok
}

/// Flip every listed bit of a base64 field's decoded bytes.
fn flip_b64_bits(b64: &str, step: usize, extra_full: usize) -> Vec<(usize, String)> {
    let raw = b64decode(b64).unwrap();
    let nbits = raw.len() * 8;
    let mut out = Vec::new();
    for bit in 0..nbits {
        let edge = bit < extra_full * 8 || bit >= nbits - extra_full * 8;
        if bit % step != 0 && !edge {
            continue;
        }
        let mut m = raw.clone();
        m[bit / 8] ^= 1 << (bit % 8);
        out.push((bit, b64encode(&m)));
    }
    out
}

#[test]
fn every_signed_body_leaf_mutation_is_rejected() {
    let t = bundle_trust();
    for f in ["bundle-ship.json", "run-canonical-stress.json"] {
        let doc = load(f);
        let b = doc.get("bundle").cloned().unwrap_or_else(|| doc.clone());
        assert!(bundle_ok(&doc, &t), "{f} baseline must verify");
        let body = bundle_body(b.as_object().unwrap());
        let sig = b.get("signature").unwrap().clone();
        let mut tally = Tally::new("signed body leaves");
        for (label, m) in mutations(&body, ALL_BITS) {
            let mut tampered = obj(&m);
            tampered.insert("signature".into(), sig.clone());
            let tampered = Value::Object(tampered);
            let d = if doc.get("bundle").is_some() {
                set(&doc, "bundle", tampered)
            } else {
                tampered
            };
            tally.expect_rejected(format!("{f} {label}"), bundle_ok(&d, &t));
        }
        tally.assert_all_rejected();
    }
}

#[test]
fn signature_fields_are_rejected_when_tampered() {
    let t = bundle_trust();
    let doc = load("bundle-ship.json");
    let sig = doc.get("signature").unwrap();
    let mut tally = Tally::new("signature object");
    // status
    for st in string_flips("SIGNED", ALL_BITS)
        .into_iter()
        .chain(["UNSIGNED - x".to_string(), String::new()])
    {
        tally.expect_rejected(
            format!("status={st}"),
            bundle_ok(&set_path(&doc, &["signature", "status"], s(&st)), &t),
        );
    }
    // every bit of the ML-DSA-65 signature
    for (bit, m) in flip_b64_bits(sig.get("signature_b64").unwrap().as_str().unwrap(), 1, 0) {
        tally.expect_rejected(
            format!("sig bit {bit}"),
            bundle_ok(&set_path(&doc, &["signature", "signature_b64"], s(&m)), &t),
        );
    }
    // every bit of the public key (unpinned), and a sample with the mutated key pinned (sig must fail)
    let pk = sig.get("public_key_b64").unwrap().as_str().unwrap();
    for (bit, m) in flip_b64_bits(pk, 1, 0) {
        let d = set_path(&doc, &["signature", "public_key_b64"], s(&m));
        tally.expect_rejected(format!("pk bit {bit}"), bundle_ok(&d, &t));
        if bit % 61 == 0 {
            let mut pinned = t.clone();
            pinned.add(&fingerprint(&b64decode(&m).unwrap())).unwrap();
            tally.expect_rejected(format!("pk bit {bit} pinned"), bundle_ok(&d, &pinned));
        }
    }
    // malformed encodings and lengths
    for bad in ["", "!!!!", &pk[..pk.len() - 4], "AAAA"] {
        tally.expect_rejected(
            "pk malformed",
            bundle_ok(
                &set_path(&doc, &["signature", "public_key_b64"], s(bad)),
                &t,
            ),
        );
        tally.expect_rejected(
            "sig malformed",
            bundle_ok(&set_path(&doc, &["signature", "signature_b64"], s(bad)), &t),
        );
    }
    for k in ["status", "public_key_b64", "signature_b64"] {
        let mut m = obj(sig);
        m.remove(k);
        tally.expect_rejected(
            format!("drop signature.{k}"),
            bundle_ok(&set(&doc, "signature", Value::Object(m)), &t),
        );
    }
    tally.assert_all_rejected();
}

#[test]
fn evidence_inventory_and_plan_mutations_are_rejected() {
    let t = bundle_trust();
    let mut tally = Tally::new("merkle inputs (inventory + plan)");
    for f in ["run-ship.json", "run-canonical-stress.json"] {
        let run = load(f);
        assert!(bundle_ok(&run, &t));
        for part in ["inventory", "plan"] {
            for (label, m) in mutations(run.get(part).unwrap(), &[0, 5]) {
                tally.expect_rejected(
                    format!("{f} {part} {label}"),
                    bundle_ok(&set(&run, part, m), &t),
                );
            }
        }
        // reorder findings across plan steps: move first finding to the end
        let inv = run.get("inventory").unwrap();
        let mut findings = inv.get("findings").unwrap().as_array().unwrap().to_vec();
        findings.rotate_left(1);
        let d = set_path(&run, &["inventory", "findings"], Value::Array(findings));
        tally.expect_rejected(format!("{f} rotate findings"), bundle_ok(&d, &t));
    }
    tally.assert_all_rejected();
}

#[test]
fn attacker_resigned_bundles_are_rejected_and_only_pinning_stops_them() {
    let t = bundle_trust();
    // Python-generated: HOLD flipped to SHIP and re-signed with the attacker's own key.
    let forged = load("attack-resigned-own-key.json");
    assert!(!bundle_ok(&forged, &t));
    let attacker = trust(&["attacker_ml_dsa_65"]);
    assert!(
        bundle_ok(&forged, &attacker),
        "positive control: forged signature is valid under the attacker key"
    );

    // Rust-generated attacker key: edit the body, re-sign, embed own key.
    use ml_dsa::{MlDsa65, SigningKey};
    let sk = SigningKey::<MlDsa65>::from_seed(&[7u8; 32].into());
    let vk = sk.expanded_key().verifying_key().encode().to_vec();
    let doc = load("bundle-ship.json");
    let mut body = bundle_body(doc.as_object().unwrap());
    body = set(&body, "tool_version", s("9.9.9"));
    let msg = bundle_signing_message(&body);
    let sig = sk
        .expanded_key()
        .sign_deterministic(&msg, b"")
        .unwrap()
        .encode()
        .to_vec();
    let mut sig_obj = obj(doc.get("signature").unwrap());
    sig_obj.insert("signature_b64".into(), s(&b64encode(&sig)));
    sig_obj.insert("public_key_b64".into(), s(&b64encode(&vk)));
    let mut forged = obj(&body);
    forged.insert("signature".into(), Value::Object(sig_obj.clone()));
    let forged = Value::Object(forged);
    let mut tally = Tally::new("attacker / structural");
    tally.expect_rejected("rust attacker key, legit pinned", bundle_ok(&forged, &t));
    let mut own = TrustSet::new();
    own.add(&fingerprint(&vk)).unwrap();
    assert!(
        bundle_ok(&forged, &own),
        "positive control for rust-signed forgery"
    );

    // attacker signature but legit public key embedded
    let legit_pk = doc
        .get("signature")
        .unwrap()
        .get("public_key_b64")
        .unwrap()
        .clone();
    tally.expect_rejected(
        "legit pk, attacker sig",
        bundle_ok(
            &set_path(&forged, &["signature", "public_key_b64"], legit_pk),
            &t,
        ),
    );

    // unsigned bundle; status forced to SIGNED; stripped signature
    let unsigned = load("run-unsigned.json");
    tally.expect_rejected("unsigned", bundle_ok(&unsigned, &t));
    tally.expect_rejected(
        "unsigned forced SIGNED",
        bundle_ok(
            &set_path(&unsigned, &["bundle", "signature", "status"], s("SIGNED")),
            &t,
        ),
    );
    let mut stripped = obj(&doc);
    stripped.remove("signature");
    tally.expect_rejected(
        "stripped signature",
        bundle_ok(&Value::Object(stripped), &t),
    );
    tally.expect_rejected(
        "signature null",
        bundle_ok(&set(&doc, "signature", Value::Null), &t),
    );

    // transplant: SHIP bundle's signature onto the HOLD bundle (same key, different body)
    let hold = load("run-hold.json");
    let ship_sig = doc.get("signature").unwrap().clone();
    tally.expect_rejected(
        "transplanted sig",
        bundle_ok(&set_path(&hold, &["bundle", "signature"], ship_sig), &t),
    );

    // not an object / wrong shapes
    tally.expect_rejected("array doc", bundle_ok(&Value::Array(vec![]), &t));
    tally.expect_rejected(
        "bundle not object",
        bundle_ok(&set(&hold, "bundle", s("x")), &t),
    );
    tally.expect_rejected("empty trust", bundle_ok(&doc, &TrustSet::new()));
    tally.assert_all_rejected();
}

#[test]
fn policy_failures_are_rejected() {
    let t = bundle_trust();
    let default = BundlePolicy::default();
    let mut tally = Tally::new("policy");
    for f in [
        "run-hold.json",
        "run-inventory-only.json",
        "run-canonical-stress.json",
    ] {
        // canonical-stress verdict is SHIP, so it is only rejected on mutation score below
        if f != "run-canonical-stress.json" {
            tally.expect_rejected(f, verify_bundle_value(&load(f), &t, &default).ok);
        }
    }
    let min = |m| BundlePolicy {
        any_verdict: true,
        min_mutation_score: Some(m),
        allow_scope_override: false,
        require_scope: None,
        min_mutants: None,
        max_equivalent: None,
        base_commit: None,
        require_rollout: None,
        max_baseline_failures: None,
        require_system_gates: false,
    };
    tally.expect_rejected(
        "hold kill_rate 2/3 < 0.9",
        verify_bundle_value(&load("run-hold.json"), &t, &min(0.9)).ok,
    );
    tally.expect_rejected(
        "stress 6/7 < 0.9",
        verify_bundle_value(&load("run-canonical-stress.json"), &t, &min(0.9)).ok,
    );
    tally.expect_rejected(
        "null gate",
        verify_bundle_value(&load("run-inventory-only.json"), &t, &min(0.0)).ok,
    );
    // the unsigned top-level run.mutation_gate must not be consulted
    let fake_gate = aegis_attest_core::json::parse(br#"{"kill_rate":1.0,"passed":true}"#).unwrap();
    let run = set(&load("run-hold.json"), "mutation_gate", fake_gate);
    tally.expect_rejected(
        "top-level gate ignored",
        verify_bundle_value(&run, &t, &min(0.9)).ok,
    );
    tally.assert_all_rejected();
    assert!(verify_bundle_value(&load("run-canonical-stress.json"), &t, &min(0.85)).ok);
}

fn anchor_ok(a: &Value, e: &[u8], t: &TrustSet) -> bool {
    verify_anchor_value(a, e, t).ok
}

#[test]
fn anchor_tampering_is_rejected() {
    let t = anchor_trust();
    let mut tally = Tally::new("anchor");
    for (name, ev) in [
        ("run-ship.json.anchor.json", bytes("run-ship.json")),
        ("evidence.bin.anchor.json", bytes("evidence.bin")),
    ] {
        let a = load(name);
        assert!(anchor_ok(&a, &ev, &t));
        for field in ["payload", "label", "anchored_at_utc", "evidence_sha3_256"] {
            let v = a.get(field).unwrap().as_str().unwrap();
            for m in string_flips(v, ALL_BITS) {
                tally.expect_rejected(
                    format!("{name} {field}"),
                    anchor_ok(&set(&a, field, s(&m)), &ev, &t),
                );
            }
            let mut dropped = obj(&a);
            dropped.remove(field);
            // dropping `label` is only accepted if the label was empty (it is not here)
            tally.expect_rejected(
                format!("{name} drop {field}"),
                anchor_ok(&Value::Object(dropped), &ev, &t),
            );
            tally.expect_rejected(
                format!("{name} {field} non-string"),
                anchor_ok(&set(&a, field, Value::Int("1".into())), &ev, &t),
            );
        }
        // '|' smuggling between time and label
        let time = a.get("anchored_at_utc").unwrap().as_str().unwrap();
        let label = a.get("label").unwrap().as_str().unwrap();
        let shifted = set(
            &set(&a, "anchored_at_utc", s(&format!("{time}|{label}"))),
            "label",
            s(""),
        );
        tally.expect_rejected(format!("{name} pipe shift"), anchor_ok(&shifted, &ev, &t));
        // evidence bytes, sampled every 13th bit plus the first/last 8 bytes
        let nbits = ev.len() * 8;
        for bit in (0..nbits).filter(|b| b % 13 == 0 || *b < 64 || *b >= nbits - 64) {
            let mut e = ev.clone();
            e[bit / 8] ^= 1 << (bit % 8);
            tally.expect_rejected(format!("{name} evidence bit {bit}"), anchor_ok(&a, &e, &t));
        }
        let mut longer = ev.clone();
        longer.push(b'\n');
        tally.expect_rejected(
            format!("{name} evidence +1 byte"),
            anchor_ok(&a, &longer, &t),
        );
        tally.expect_rejected(
            format!("{name} evidence truncated"),
            anchor_ok(&a, &ev[..ev.len() - 1], &t),
        );
        // keys and signatures: ML-DSA sig every 7th bit, SLH-DSA every 97th + 32-byte edges, pks every bit
        for (alg, sig_step, edge) in [("ml_dsa_65", 7, 0), ("slh_dsa_sha2_128f", 97, 32)] {
            let sig = a
                .get(alg)
                .unwrap()
                .get("signature_b64")
                .unwrap()
                .as_str()
                .unwrap();
            for (bit, m) in flip_b64_bits(sig, sig_step, edge) {
                tally.expect_rejected(
                    format!("{name} {alg} sig bit {bit}"),
                    anchor_ok(&set_path(&a, &[alg, "signature_b64"], s(&m)), &ev, &t),
                );
            }
            let pk = a
                .get(alg)
                .unwrap()
                .get("public_key_b64")
                .unwrap()
                .as_str()
                .unwrap();
            let pk_step = if alg == "ml_dsa_65" { 3 } else { 1 };
            for (bit, m) in flip_b64_bits(pk, pk_step, 0) {
                tally.expect_rejected(
                    format!("{name} {alg} pk bit {bit}"),
                    anchor_ok(&set_path(&a, &[alg, "public_key_b64"], s(&m)), &ev, &t),
                );
            }
            let mut m = obj(&a);
            m.remove(alg);
            tally.expect_rejected(
                format!("{name} drop {alg}"),
                anchor_ok(&Value::Object(m), &ev, &t),
            );
        }
    }
    // cross-anchor swap: valid evidence and record, but the ML-DSA block from another anchor
    let a1 = load("run-ship.json.anchor.json");
    let a2 = load("evidence.bin.anchor.json");
    let swapped = set(&a1, "ml_dsa_65", a2.get("ml_dsa_65").unwrap().clone());
    tally.expect_rejected(
        "swapped ml_dsa block",
        anchor_ok(&swapped, &bytes("run-ship.json"), &t),
    );
    tally.expect_rejected(
        "evidence substitution",
        anchor_ok(&a1, &bytes("evidence.bin"), &t),
    );
    // only one of the two keys pinned
    tally.expect_rejected(
        "only ml pinned",
        anchor_ok(&a1, &bytes("run-ship.json"), &trust(&["anchor_ml_dsa_65"])),
    );
    tally.expect_rejected(
        "only slh pinned",
        anchor_ok(
            &a1,
            &bytes("run-ship.json"),
            &trust(&["anchor_slh_dsa_sha2_128f"]),
        ),
    );
    tally.assert_all_rejected();
}

#[test]
fn attacker_resigned_anchor_is_rejected_unless_attacker_pinned() {
    use ml_dsa::{MlDsa65, SigningKey};
    use slh_dsa::{Sha2_128f, SigningKey as SlhKey, signature::Keypair};
    let evidence = b"attacker evidence".to_vec();
    let digest = merkle::sha3_hex(&evidence);
    let payload = anchor_payload(&digest, "2026-12-01T00:00:00+00:00", "x").unwrap();
    let ml = SigningKey::<MlDsa65>::from_seed(&[9u8; 32].into());
    let ml_pk = ml.expanded_key().verifying_key().encode().to_vec();
    let ml_sig = ml
        .expanded_key()
        .sign_deterministic(payload.as_bytes(), b"")
        .unwrap()
        .encode()
        .to_vec();
    let slh = SlhKey::<Sha2_128f>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
    let slh_pk = slh.verifying_key().to_vec();
    let slh_sig = slh
        .try_sign_with_context(payload.as_bytes(), b"", None)
        .unwrap()
        .to_vec();

    let legit = load("run-ship.json.anchor.json");
    let mut a = obj(&legit);
    a.insert("payload".into(), s(&payload));
    a.insert("evidence_sha3_256".into(), s(&digest));
    a.insert("anchored_at_utc".into(), s("2026-12-01T00:00:00+00:00"));
    a.insert("label".into(), s("x"));
    let a = Value::Object(a);
    let a = set_path(&a, &["ml_dsa_65", "public_key_b64"], s(&b64encode(&ml_pk)));
    let a = set_path(&a, &["ml_dsa_65", "signature_b64"], s(&b64encode(&ml_sig)));
    let a = set_path(
        &a,
        &["slh_dsa_sha2_128f", "public_key_b64"],
        s(&b64encode(&slh_pk)),
    );
    let forged = set_path(
        &a,
        &["slh_dsa_sha2_128f", "signature_b64"],
        s(&b64encode(&slh_sig)),
    );

    let mut attacker = TrustSet::new();
    attacker.add(&fingerprint(&ml_pk)).unwrap();
    attacker.add(&fingerprint(&slh_pk)).unwrap();
    assert!(anchor_ok(&forged, &evidence, &attacker), "positive control");

    let mut tally = Tally::new("attacker anchors");
    tally.expect_rejected(
        "attacker keys, legit pinned",
        anchor_ok(&forged, &evidence, &anchor_trust()),
    );
    // mixed: legit ML-DSA block (signature over a different payload) + attacker SLH
    let mixed = set(
        &forged,
        "ml_dsa_65",
        legit.get("ml_dsa_65").unwrap().clone(),
    );
    let mut both = anchor_trust();
    both.add(&fingerprint(&slh_pk)).unwrap();
    tally.expect_rejected("mixed keys", anchor_ok(&mixed, &evidence, &both));
    // only one attacker key pinned
    let mut half = anchor_trust();
    half.add(&fingerprint(&ml_pk)).unwrap();
    tally.expect_rejected("half attacker pinned", anchor_ok(&forged, &evidence, &half));
    tally.assert_all_rejected();
}

/// These fields sit OUTSIDE what the signatures cover. Editing them must not change
/// the result; this test makes that boundary explicit (see docs/ATTESTATION-FORMAT.md).
#[test]
fn informational_fields_are_documented_as_unsigned() {
    let t = bundle_trust();
    let run = load("run-ship.json");
    for path in [
        &["bundle", "signature", "backend"][..],
        &["bundle", "signature", "key_id"],
        &["bundle", "signature", "algorithm"],
        &["bundle", "signature", "signed_message"],
        &["refactor"],
        &["mutation_gate"],
    ] {
        let d = set_path(&run, path, s("edited"));
        assert!(
            verify_bundle_value(&d, &t, &BundlePolicy::default()).ok,
            "{path:?}"
        );
    }
    let at = anchor_trust();
    let a = load("run-ship.json.anchor.json");
    let ev = bytes("run-ship.json");
    for path in [
        &["evidence_bytes"][..],
        &["anchor_version"],
        &["timestamp_source"],
        &["meaning"],
        &["ml_dsa_65", "standard"],
        &["ml_dsa_65", "key_id"],
        &["slh_dsa_sha2_128f", "key_id"],
    ] {
        assert!(
            anchor_ok(&set_path(&a, path, s("edited")), &ev, &at),
            "{path:?}"
        );
    }
}
