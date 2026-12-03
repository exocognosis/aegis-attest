//! Artifact re-anchor record (anchor format 3): a customer artifact that already carries a
//! detached Ed25519 signature is countersigned with ML-DSA-65 and SLH-DSA-SHA2-128f.
//!
//! Every check is recomputed and always reported; a missing field is a failure, never a
//! skipped check. Check names match the reference verifier (`aegis-verify.py reanchor-artifact`).

use sha2::{Digest, Sha256};

use crate::crypto::{b64decode, fingerprint, verify_ml_dsa_65, verify_slh_dsa_sha2_128f};
use crate::json::{self, Value};
use crate::merkle;
use crate::trust::TrustSet;
use crate::verify::Report;

pub const ANCHOR_VERSION_3: &str = "3";
pub const DOMAIN: &[u8] = b"AEGIS-REANCHOR-ARTIFACT-3\n";
pub const CLASSICAL_ALGORITHM: &str = "Ed25519";
pub const SIGNED_MESSAGE: &str = "exact artifact bytes";

/// `"AEGIS-REANCHOR-ARTIFACT-3\n" || hex(SHA3-256(canonical_json(statement)))`.
pub fn payload(statement: &Value) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend_from_slice(merkle::sha3_hex(&statement.canonical()).as_bytes());
    m
}

/// The fixed `trust_root.statement` text, rebuilt from the other fields.
pub fn trust_root_text(from_utc: &str, ml_id: &str, slh_id: &str, classical_fp: &str) -> String {
    format!(
        "From {from_utc}, the ML-DSA-65 key {ml_id} and the SLH-DSA-SHA2-128f key {slh_id} are the trust root \
         for this artifact. The {CLASSICAL_ALGORITHM} signature by key {classical_fp} verified under a pinned key \
         at that time and is kept as history; after this time it must not be accepted on its own."
    )
}

/// Strict Ed25519 (RFC 8032) verification: 32-byte key, 64-byte signature, `verify_strict`.
pub fn verify_ed25519(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    vk.verify_strict(msg, &Signature::from_bytes(&sig)).is_ok()
}

/// Parse an RFC 3339 timestamp with a mandatory offset (`Z` or `±HH:MM`, optional
/// fractional seconds; `T`, `t` or a space between date and time) into nanoseconds
/// since the Unix epoch. Returns `None` for anything else, including naive times.
pub fn parse_utc(s: &str) -> Option<i128> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = b.get(r)?;
        if !t.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(t).ok()?.parse().ok()
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (y, mo, d, h, mi, sec) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    let mut i = 19;
    let mut nanos: i128 = 0;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        let mut j = start;
        while b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j == start || j - start > 9 {
            return None;
        }
        let frac: i128 = std::str::from_utf8(&b[start..j]).ok()?.parse().ok()?;
        nanos = frac * 10i128.pow((9 - (j - start)) as u32);
        i = j;
    }
    let offset_min: i64 = match b.get(i) {
        Some(b'Z' | b'z') if i + 1 == b.len() => 0,
        Some(&c @ (b'+' | b'-')) if i + 6 == b.len() && b[i + 3] == b':' => {
            let (oh, om) = (num(i + 1..i + 3)?, num(i + 4..i + 6)?);
            if oh > 23 || om > 59 {
                return None;
            }
            let o = oh * 60 + om;
            if c == b'-' { -o } else { o }
        }
        _ => return None,
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > dim[(mo - 1) as usize]
        || h > 23
        || mi > 59
        || sec > 59
    {
        return None;
    }
    // days from civil (Howard Hinnant)
    let (yy, mm) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + sec - offset_min * 60;
    Some(i128::from(secs) * 1_000_000_000 + nanos)
}

/// Verify an artifact re-anchor record against the exact artifact bytes.
///
/// `trust` pins the ML-DSA-65 and SLH-DSA keys; `classical_trust` is a separate set that
/// pins the Ed25519 key (a fingerprint in `trust` never counts as a classical pin).
/// `not_after`: optional cutoff in nanoseconds since the epoch (see [`parse_utc`]).
pub fn verify_reanchor_artifact(
    record_bytes: &[u8],
    artifact: &[u8],
    trust: &TrustSet,
    classical_trust: &TrustSet,
    not_after: Option<i128>,
) -> Report {
    match json::parse(record_bytes) {
        Ok(v) => verify_reanchor_artifact_value(&v, artifact, trust, classical_trust, not_after),
        Err(e) => Report::failed("reanchor-artifact", e.to_string()),
    }
}

pub fn verify_reanchor_artifact_value(
    record: &Value,
    artifact: &[u8],
    trust: &TrustSet,
    classical_trust: &TrustSet,
    not_after: Option<i128>,
) -> Report {
    let mut r = Report::new("reanchor-artifact");
    let Some(st) = record.get("statement").filter(|s| s.as_object().is_some()) else {
        r.checks.push(("format_3", false));
        return r.finish();
    };
    let sub = |k: &str| st.get(k).filter(|v| v.as_object().is_some());
    let (art, cl, tr) = (sub("artifact"), sub("classical"), sub("trust_root"));
    fn s_of<'a>(o: Option<&'a Value>, k: &str) -> Option<&'a str> {
        o.and_then(|o| o.get(k)).and_then(Value::as_str)
    }

    let stored_payload = record.get("payload").and_then(Value::as_str);
    r.checks
        .push(("payload_is_string", stored_payload.is_some()));
    r.checks.push((
        "format_3",
        record.get("anchor_version").and_then(Value::as_str) == Some(ANCHOR_VERSION_3)
            && st.get("anchor_version").and_then(Value::as_str) == Some(ANCHOR_VERSION_3),
    ));
    let msg = payload(st);
    r.checks.push((
        "payload_recomputed_matches",
        stored_payload.map(str::as_bytes) == Some(msg.as_slice()),
    ));

    let len_ok = match art.and_then(|a| a.get("bytes")) {
        Some(Value::Int(n)) => n.parse::<usize>().ok() == Some(artifact.len()),
        _ => false,
    };
    r.checks.push((
        "artifact_hash_matches",
        s_of(art, "sha3_256") == Some(merkle::sha3_hex(artifact).as_str())
            && s_of(art, "sha256") == Some(hex::encode(Sha256::digest(artifact)).as_str())
            && len_ok,
    ));

    type VerifyFn = fn(&[u8], &[u8], &[u8]) -> bool;
    let algs: [(&str, [&'static str; 3], &str, VerifyFn); 2] = [
        (
            "ml_dsa_65",
            [
                "ml_dsa_65_key_pinned",
                "ml_dsa_65_key_bound_in_statement",
                "ml_dsa_65_valid",
            ],
            "ml_dsa_65_key_id",
            verify_ml_dsa_65,
        ),
        (
            "slh_dsa_sha2_128f",
            [
                "slh_dsa_key_pinned",
                "slh_dsa_key_bound_in_statement",
                "slh_dsa_valid",
            ],
            "slh_dsa_sha2_128f_key_id",
            verify_slh_dsa_sha2_128f,
        ),
    ];
    for (field, [pinned, bound, valid], tr_key, verify) in algs {
        let get = |k: &str| {
            record
                .get(field)
                .and_then(|o| o.get(k))
                .and_then(Value::as_str)
                .and_then(b64decode)
        };
        let (pk, sig) = (get("public_key_b64"), get("signature_b64"));
        let fp = pk.as_deref().map(fingerprint);
        r.checks
            .push((pinned, fp.as_deref().is_some_and(|f| trust.contains(f))));
        r.checks
            .push((bound, fp.is_some() && fp.as_deref() == s_of(tr, tr_key)));
        r.signer_fingerprints.extend(fp);
        r.checks.push((
            valid,
            matches!((pk, sig), (Some(pk), Some(sig)) if verify(&pk, &msg, &sig)),
        ));
    }

    let cpk = s_of(cl, "public_key_b64").and_then(b64decode);
    let csig = s_of(cl, "signature_b64").and_then(b64decode);
    let cfp = cpk.as_deref().map(fingerprint);
    r.checks.push((
        "classical_algorithm_ed25519",
        s_of(cl, "algorithm") == Some(CLASSICAL_ALGORITHM)
            && s_of(cl, "signed_message") == Some(SIGNED_MESSAGE),
    ));
    r.checks.push((
        "classical_key_fingerprint_bound",
        cfp.is_some() && cfp.as_deref() == s_of(cl, "key_fingerprint_sha3_256"),
    ));
    r.checks.push((
        "classical_key_pinned",
        cfp.as_deref().is_some_and(|f| classical_trust.contains(f)),
    ));
    r.checks.push((
        "classical_signature_hash_bound",
        csig.as_deref()
            .map(merkle::sha3_hex)
            .is_some_and(|h| Some(h.as_str()) == s_of(cl, "signature_sha3_256")),
    ));
    r.checks.push((
        "classical_signature_still_valid",
        matches!((&cpk, &csig), (Some(pk), Some(sig)) if verify_ed25519(pk, artifact, sig)),
    ));
    r.signer_fingerprints.extend(cfp);

    let ts = st.get("anchored_at_utc").and_then(Value::as_str);
    let text_ok = match (
        ts,
        s_of(tr, "ml_dsa_65_key_id"),
        s_of(tr, "slh_dsa_sha2_128f_key_id"),
        s_of(cl, "key_fingerprint_sha3_256"),
    ) {
        (Some(ts), Some(ml), Some(slh), Some(c)) => {
            s_of(tr, "from_utc") == Some(ts)
                && s_of(tr, "statement") == Some(trust_root_text(ts, ml, slh, c).as_str())
        }
        _ => false,
    };
    r.checks.push(("trust_root_statement_matches", text_ok));
    if let Some(cutoff) = not_after {
        r.checks.push((
            "anchored_not_after_cutoff",
            ts.and_then(parse_utc).is_some_and(|t| t <= cutoff),
        ));
    }
    r.verdict = Some(
        if r.checks.iter().all(|(_, ok)| *ok) {
            "ANCHORED"
        } else {
            "FAILED"
        }
        .into(),
    );
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::parse_utc;

    #[test]
    fn rfc3339_instants() {
        let z = parse_utc("2026-12-03T01:16:43.522280+00:00");
        assert_eq!(z, parse_utc("2026-12-03T01:16:43.52228Z"));
        assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(
            parse_utc("2000-03-01T00:00:00Z"),
            Some(951_868_800_000_000_000)
        );
        assert!(parse_utc("2027-01-01T00:00:00Z") > parse_utc("2026-12-31T23:00:00-00:59"));
        for bad in [
            "2027-01-01",
            "2027-01-01T00:00:00",
            "2027-02-29T00:00:00Z",
            "2027-01-01T24:00:00Z",
            "2027-01-01T00:00:00+0100",
            "x",
        ] {
            assert_eq!(parse_utc(bad), None, "{bad}");
        }
    }
}
