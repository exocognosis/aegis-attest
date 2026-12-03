//! Artifact re-anchor record (anchor format 3). Fixtures: fixtures/generate_main.py
//! (aegis reanchor-artifact on the engine's example CycloneDX SBOM).
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::TrustSet;
use aegis_attest_core::anchor3::{
    parse_utc, payload, trust_root_text, verify_reanchor_artifact, verify_reanchor_artifact_value,
};
use aegis_attest_core::crypto::{b64decode, b64encode, fingerprint};
use aegis_attest_core::json::Value;
use aegis_attest_core::merkle;
use aegis_attest_core::verify::{Report, verify_anchor_value};

const GOOD: &str = "anchor3/good.reanchor.json";
const ALL_BITS: &[u32] = &[0, 1, 2, 3, 4, 5, 6];

fn artifact() -> Vec<u8> {
    bytes("anchor3/sbom.cdx.json")
}
fn pqc() -> TrustSet {
    trust(&["anchor3_ml_dsa_65", "anchor3_slh_dsa_sha2_128f"])
}
fn classical() -> TrustSet {
    trust(&["anchor3_classical_ed25519"])
}
fn cutoff() -> i128 {
    parse_utc(&fp("anchor3_cutoff_utc")).unwrap()
}
fn run(rec: &Value) -> Report {
    verify_reanchor_artifact_value(rec, &artifact(), &pqc(), &classical(), None)
}
fn failed(r: &Report) -> Vec<&'static str> {
    r.checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(k, _)| *k)
        .collect()
}

#[test]
fn good_record_verifies_and_reports_every_check() {
    let r = verify_reanchor_artifact(
        &bytes(GOOD),
        &artifact(),
        &pqc(),
        &classical(),
        Some(cutoff()),
    );
    assert!(r.ok, "{:?}", failed(&r));
    assert_eq!(r.verdict.as_deref(), Some("ANCHORED"));
    let names: Vec<_> = r.checks.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        names,
        [
            "payload_is_string",
            "format_3",
            "payload_recomputed_matches",
            "artifact_hash_matches",
            "ml_dsa_65_key_pinned",
            "ml_dsa_65_key_bound_in_statement",
            "ml_dsa_65_valid",
            "slh_dsa_key_pinned",
            "slh_dsa_key_bound_in_statement",
            "slh_dsa_valid",
            "classical_algorithm_ed25519",
            "classical_key_fingerprint_bound",
            "classical_key_pinned",
            "classical_signature_hash_bound",
            "classical_signature_still_valid",
            "trust_root_statement_matches",
            "anchored_not_after_cutoff",
        ]
    );
    // the detached signature shipped next to the artifact is the one embedded as history
    let sig = String::from_utf8(bytes("anchor3/sbom.cdx.json.sig")).unwrap();
    let rec = load(GOOD);
    let cl = rec.get("statement").unwrap().get("classical").unwrap();
    assert_eq!(cl.get("signature_b64").unwrap().as_str(), Some(sig.trim()));
}

#[test]
fn engine_threat_cases_fail_for_their_documented_reason() {
    for (f, want) in [
        (
            "anchor3/bad-unpinned-classical.json",
            "classical_key_pinned",
        ),
        (
            "anchor3/bad-garbage-classical.json",
            "classical_signature_still_valid",
        ),
    ] {
        let r = run(&load(f));
        assert_eq!(failed(&r), [want], "{f}");
    }
    // the rogue key passes the classical pin only if somebody pins it
    let rogue = trust(&["anchor3_rogue_ed25519"]);
    let r = verify_reanchor_artifact_value(
        &load("anchor3/bad-unpinned-classical.json"),
        &artifact(),
        &pqc(),
        &rogue,
        None,
    );
    assert!(r.ok, "positive control: {:?}", failed(&r));
}

#[test]
fn pins_are_separate_and_cutoff_is_enforced() {
    let rec = load(GOOD);
    // classical fingerprint in the PQC pin set does not count as a classical pin
    let mut mixed = pqc();
    mixed.add(&fp("anchor3_classical_ed25519")).unwrap();
    let r = verify_reanchor_artifact_value(&rec, &artifact(), &mixed, &TrustSet::new(), None);
    assert_eq!(failed(&r), ["classical_key_pinned"]);
    // PQC keys in the classical set do not count as PQC pins
    let r = verify_reanchor_artifact_value(&rec, &artifact(), &classical(), &pqc(), None);
    assert_eq!(
        failed(&r),
        [
            "ml_dsa_65_key_pinned",
            "slh_dsa_key_pinned",
            "classical_key_pinned"
        ]
    );
    let r = verify_reanchor_artifact_value(
        &rec,
        &artifact(),
        &trust(&["anchor3_ml_dsa_65"]),
        &classical(),
        None,
    );
    assert_eq!(failed(&r), ["slh_dsa_key_pinned"]);
    // cutoff: equal passes, one nanosecond earlier fails
    let at = |c| verify_reanchor_artifact_value(&rec, &artifact(), &pqc(), &classical(), Some(c));
    assert!(at(cutoff()).ok);
    assert_eq!(failed(&at(cutoff() - 1)), ["anchored_not_after_cutoff"]);
}

#[test]
fn formats_2_and_3_never_cross_verify() {
    // a format-3 record fed to the format-2 verifier
    let r = verify_anchor_value(&load(GOOD), &artifact(), &pqc());
    assert!(!r.ok);
    // a format-2 anchor fed to the format-3 verifier
    let r = verify_reanchor_artifact_value(
        &load("evidence.bin.anchor.json"),
        &bytes("evidence.bin"),
        &anchor_trust(),
        &classical(),
        None,
    );
    assert!(!r.ok && failed(&r) == ["format_3"]);
    // a format-2 style payload over the same statement does not verify
    let rec = load(GOOD);
    let st = rec.get("statement").unwrap();
    let mut p2 = b"AEGIS-REANCHOR-1|".to_vec();
    p2.extend_from_slice(merkle::sha3_hex(&st.canonical()).as_bytes());
    assert_ne!(p2, payload(st));
}

/// Re-sign a (possibly edited) statement with test PQC keys that are pinned in the returned
/// set. The baseline statement is first rebound to the test keys (ids and trust-root text),
/// so an unedited re-sign verifies and each edit fails only the checks it targets.
fn resign3(edit: impl FnOnce(Value) -> Value) -> (Value, TrustSet) {
    use ml_dsa::{MlDsa65, SigningKey};
    use slh_dsa::{Sha2_128f, SigningKey as SlhKey, signature::Keypair};
    let ml = SigningKey::<MlDsa65>::from_seed(&[3u8; 32].into());
    let ml_pk = ml.expanded_key().verifying_key().encode().to_vec();
    let slh = SlhKey::<Sha2_128f>::slh_keygen_internal(&[4; 16], &[5; 16], &[6; 16]);
    let slh_pk = slh.verifying_key().to_vec();
    let (ml_id, slh_id) = (fingerprint(&ml_pk), fingerprint(&slh_pk));

    let rec = load(GOOD);
    let st = rec.get("statement").unwrap();
    let ts = st.get("anchored_at_utc").unwrap().as_str().unwrap();
    let cfp = st
        .get("classical")
        .unwrap()
        .get("key_fingerprint_sha3_256")
        .unwrap()
        .as_str()
        .unwrap();
    let st = set_path(st, &["trust_root", "ml_dsa_65_key_id"], s(&ml_id));
    let st = set_path(&st, &["trust_root", "slh_dsa_sha2_128f_key_id"], s(&slh_id));
    let st = set_path(
        &st,
        &["trust_root", "statement"],
        s(&trust_root_text(ts, &ml_id, &slh_id, cfp)),
    );
    let st = edit(st);
    let msg = payload(&st);
    let ml_sig = ml
        .expanded_key()
        .sign_deterministic(&msg, b"")
        .unwrap()
        .encode()
        .to_vec();
    let slh_sig = slh.try_sign_with_context(&msg, b"", None).unwrap().to_vec();
    let rec = set(&rec, "statement", st);
    let rec = set(&rec, "payload", s(std::str::from_utf8(&msg).unwrap()));
    let rec = set_path(
        &rec,
        &["ml_dsa_65", "public_key_b64"],
        s(&b64encode(&ml_pk)),
    );
    let rec = set_path(
        &rec,
        &["ml_dsa_65", "signature_b64"],
        s(&b64encode(&ml_sig)),
    );
    let rec = set_path(
        &rec,
        &["slh_dsa_sha2_128f", "public_key_b64"],
        s(&b64encode(&slh_pk)),
    );
    let rec = set_path(
        &rec,
        &["slh_dsa_sha2_128f", "signature_b64"],
        s(&b64encode(&slh_sig)),
    );
    let mut t = TrustSet::new();
    t.add(&ml_id).unwrap();
    t.add(&slh_id).unwrap();
    (rec, t)
}

#[test]
fn resigned_statement_edits_fail_exactly_their_check() {
    let (ok_rec, t) = resign3(|st| st);
    let art = artifact();
    let go = |rec: &Value, t: &TrustSet| {
        verify_reanchor_artifact_value(rec, &art, t, &classical(), None)
    };
    assert!(
        go(&ok_rec, &t).ok,
        "control: {:?}",
        failed(&go(&ok_rec, &t))
    );

    // a second, pinned Ed25519 key that really signed the artifact
    use ed25519_dalek::{Signer, SigningKey as EdKey};
    let ed = EdKey::from_bytes(&[8u8; 32]);
    let ed_pk = ed.verifying_key().to_bytes().to_vec();
    let ed_sig = ed.sign(&art).to_bytes().to_vec();

    type Edit = Box<dyn Fn(Value) -> Value>;
    let cases: Vec<(&str, Edit, &[&str])> = vec![
        (
            "statement version",
            Box::new(|st| set(&st, "anchor_version", s("2"))),
            &["format_3"],
        ),
        (
            "artifact sha3",
            Box::new(|st| set_path(&st, &["artifact", "sha3_256"], s(&"0".repeat(64)))),
            &["artifact_hash_matches"],
        ),
        (
            "artifact sha256",
            Box::new(|st| set_path(&st, &["artifact", "sha256"], s(&"0".repeat(64)))),
            &["artifact_hash_matches"],
        ),
        (
            "artifact bytes",
            Box::new(|st| set_path(&st, &["artifact", "bytes"], Value::Int("1".into()))),
            &["artifact_hash_matches"],
        ),
        (
            "artifact bytes as string",
            Box::new(|st| {
                let n = st
                    .get("artifact")
                    .unwrap()
                    .get("bytes")
                    .unwrap()
                    .canonical();
                set_path(
                    &st,
                    &["artifact", "bytes"],
                    s(std::str::from_utf8(&n).unwrap()),
                )
            }),
            &["artifact_hash_matches"],
        ),
        (
            "trust root ml id",
            Box::new(|st| set_path(&st, &["trust_root", "ml_dsa_65_key_id"], s(&"1".repeat(64)))),
            &[
                "ml_dsa_65_key_bound_in_statement",
                "trust_root_statement_matches",
            ],
        ),
        (
            "trust root slh id",
            Box::new(|st| {
                set_path(
                    &st,
                    &["trust_root", "slh_dsa_sha2_128f_key_id"],
                    s(&"1".repeat(64)),
                )
            }),
            &[
                "slh_dsa_key_bound_in_statement",
                "trust_root_statement_matches",
            ],
        ),
        (
            "trust root text",
            Box::new(|st| {
                let t = st
                    .get("trust_root")
                    .unwrap()
                    .get("statement")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .replace("must not", "may");
                set_path(&st, &["trust_root", "statement"], s(&t))
            }),
            &["trust_root_statement_matches"],
        ),
        (
            "from_utc",
            Box::new(|st| {
                set_path(
                    &st,
                    &["trust_root", "from_utc"],
                    s("2020-01-01T00:00:00+00:00"),
                )
            }),
            &["trust_root_statement_matches"],
        ),
        (
            "algorithm",
            Box::new(|st| set_path(&st, &["classical", "algorithm"], s("ECDSA-P256"))),
            &["classical_algorithm_ed25519"],
        ),
        (
            "signed_message",
            Box::new(|st| {
                set_path(
                    &st,
                    &["classical", "signed_message"],
                    s("sha256 of artifact"),
                )
            }),
            &["classical_algorithm_ed25519"],
        ),
        (
            "classical fp",
            Box::new(|st| {
                set_path(
                    &st,
                    &["classical", "key_fingerprint_sha3_256"],
                    s(&"2".repeat(64)),
                )
            }),
            &[
                "classical_key_fingerprint_bound",
                "trust_root_statement_matches",
            ],
        ),
        (
            "classical sig hash",
            Box::new(|st| {
                set_path(
                    &st,
                    &["classical", "signature_sha3_256"],
                    s(&"3".repeat(64)),
                )
            }),
            &["classical_signature_hash_bound"],
        ),
        (
            "classical sig garbage",
            Box::new(|st| {
                let z = b64encode(&[0u8; 64]);
                let st = set_path(&st, &["classical", "signature_b64"], s(&z));
                set_path(
                    &st,
                    &["classical", "signature_sha3_256"],
                    s(&merkle::sha3_hex(&[0u8; 64])),
                )
            }),
            &["classical_signature_still_valid"],
        ),
        (
            "classical sig truncated",
            Box::new(|st| {
                let z = b64encode(&[1u8; 63]);
                let st = set_path(&st, &["classical", "signature_b64"], s(&z));
                set_path(
                    &st,
                    &["classical", "signature_sha3_256"],
                    s(&merkle::sha3_hex(&[1u8; 63])),
                )
            }),
            &["classical_signature_still_valid"],
        ),
        // another key that genuinely signed the artifact, consistently bound everywhere, but not pinned
        (
            "unpinned but valid classical key",
            Box::new(move |st| {
                let cfp = fingerprint(&ed_pk);
                let st = set_path(&st, &["classical", "public_key_b64"], s(&b64encode(&ed_pk)));
                let st = set_path(&st, &["classical", "key_fingerprint_sha3_256"], s(&cfp));
                let st = set_path(&st, &["classical", "signature_b64"], s(&b64encode(&ed_sig)));
                let st = set_path(
                    &st,
                    &["classical", "signature_sha3_256"],
                    s(&merkle::sha3_hex(&ed_sig)),
                );
                let tr = st.get("trust_root").unwrap();
                let text = trust_root_text(
                    tr.get("from_utc").unwrap().as_str().unwrap(),
                    tr.get("ml_dsa_65_key_id").unwrap().as_str().unwrap(),
                    tr.get("slh_dsa_sha2_128f_key_id")
                        .unwrap()
                        .as_str()
                        .unwrap(),
                    &cfp,
                );
                set_path(&st, &["trust_root", "statement"], s(&text))
            }),
            &["classical_key_pinned"],
        ),
        (
            "anchored_at moved",
            Box::new(|st| set(&st, "anchored_at_utc", s("2020-01-01T00:00:00+00:00"))),
            &["trust_root_statement_matches"],
        ),
        (
            "trust_root missing",
            Box::new(|st| {
                let mut m = obj(&st);
                m.remove("trust_root");
                Value::Object(m)
            }),
            &[
                "ml_dsa_65_key_bound_in_statement",
                "slh_dsa_key_bound_in_statement",
                "trust_root_statement_matches",
            ],
        ),
        (
            "classical missing",
            Box::new(|st| {
                let mut m = obj(&st);
                m.remove("classical");
                Value::Object(m)
            }),
            &[
                "classical_algorithm_ed25519",
                "classical_key_fingerprint_bound",
                "classical_key_pinned",
                "classical_signature_hash_bound",
                "classical_signature_still_valid",
                "trust_root_statement_matches",
            ],
        ),
        (
            "artifact missing",
            Box::new(|st| {
                let mut m = obj(&st);
                m.remove("artifact");
                Value::Object(m)
            }),
            &["artifact_hash_matches"],
        ),
    ];
    for (label, edit, want) in cases {
        let (rec, t) = resign3(edit);
        let r = go(&rec, &t);
        assert_eq!(failed(&r), want, "{label}");
    }
    // record-level version and payload
    let r = go(&set(&ok_rec, "anchor_version", s("2")), &t);
    assert_eq!(failed(&r), ["format_3"]);
    let r = go(&set(&ok_rec, "payload", Value::Null), &t);
    assert_eq!(
        failed(&r),
        ["payload_is_string", "payload_recomputed_matches"]
    );
    let r = go(&set(&ok_rec, "statement", s("x")), &t);
    assert_eq!(failed(&r), ["format_3"]);
    // cutoff on an unparseable anchored_at_utc fails closed
    let (rec, t2) = resign3(|st| {
        let st = set(&st, "anchored_at_utc", s("yesterday"));
        set_path(&st, &["trust_root", "from_utc"], s("yesterday"))
    });
    let r = verify_reanchor_artifact_value(&rec, &art, &t2, &classical(), Some(i128::MAX));
    assert!(failed(&r).contains(&"anchored_not_after_cutoff"));
}

#[test]
fn tampering_with_the_signed_record_is_rejected() {
    let rec = load(GOOD);
    let art = artifact();
    let mut tally = Tally::new("anchor format 3");
    for (label, m) in mutations(rec.get("statement").unwrap(), ALL_BITS) {
        tally.expect_rejected(
            format!("statement {label}"),
            run(&set(&rec, "statement", m)).ok,
        );
    }
    for m in string_flips(rec.get("payload").unwrap().as_str().unwrap(), ALL_BITS) {
        tally.expect_rejected("payload", run(&set(&rec, "payload", s(&m))).ok);
    }
    // every bit of the stored Ed25519 signature (statement re-hashed is not needed: the signature
    // hash and the Ed25519 check both catch it, and the PQC signatures cover the statement)
    let cl = rec.get("statement").unwrap().get("classical").unwrap();
    let sig = b64decode(cl.get("signature_b64").unwrap().as_str().unwrap()).unwrap();
    for bit in 0..sig.len() * 8 {
        let mut m = sig.clone();
        m[bit / 8] ^= 1 << (bit % 8);
        let d = set_path(
            &rec,
            &["statement", "classical", "signature_b64"],
            s(&b64encode(&m)),
        );
        tally.expect_rejected(format!("ed25519 sig bit {bit}"), run(&d).ok);
    }
    // artifact bytes: every 11th bit plus the first and last 8 bytes; one byte longer/shorter
    let n = art.len() * 8;
    for bit in (0..n).filter(|b| b % 11 == 0 || *b < 64 || *b >= n - 64) {
        let mut a = art.clone();
        a[bit / 8] ^= 1 << (bit % 8);
        tally.expect_rejected(
            format!("artifact bit {bit}"),
            verify_reanchor_artifact_value(&rec, &a, &pqc(), &classical(), None).ok,
        );
    }
    let mut longer = art.clone();
    longer.push(b'\n');
    tally.expect_rejected(
        "artifact +1",
        verify_reanchor_artifact_value(&rec, &longer, &pqc(), &classical(), None).ok,
    );
    tally.expect_rejected(
        "artifact -1",
        verify_reanchor_artifact_value(&rec, &art[..art.len() - 1], &pqc(), &classical(), None).ok,
    );
    // PQC signatures and keys, sampled
    for (alg, step) in [("ml_dsa_65", 13usize), ("slh_dsa_sha2_128f", 211)] {
        for field in ["signature_b64", "public_key_b64"] {
            let v = b64decode(rec.get(alg).unwrap().get(field).unwrap().as_str().unwrap()).unwrap();
            let step = if field == "public_key_b64" && alg == "slh_dsa_sha2_128f" {
                1
            } else {
                step
            };
            for bit in (0..v.len() * 8).step_by(step) {
                let mut m = v.clone();
                m[bit / 8] ^= 1 << (bit % 8);
                let d = set_path(&rec, &[alg, field], s(&b64encode(&m)));
                tally.expect_rejected(format!("{alg} {field} bit {bit}"), run(&d).ok);
            }
        }
    }
    tally.assert_all_rejected();
}

/// Fields outside the PQC signatures. Editing them must not change the result.
#[test]
fn informational_fields_of_format_3() {
    let rec = load(GOOD);
    for path in [
        &["ml_dsa_65", "standard"][..],
        &["ml_dsa_65", "key_id"],
        &["slh_dsa_sha2_128f", "standard"],
        &["slh_dsa_sha2_128f", "key_id"],
    ] {
        assert!(run(&set_path(&rec, path, s("edited"))).ok, "{path:?}");
    }
}
