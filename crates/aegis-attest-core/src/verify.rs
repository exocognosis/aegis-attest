//! Bundle (formats 1.0 and 1.1) and re-anchor record (format 2) verification.
//!
//! Check names match the Python reference verifier (`tools/aegis-verify.py`) so
//! reports from both can be diffed. Checks this verifier adds on top of the
//! reference are listed in `docs/ATTESTATION-FORMAT.md` ("Verifier strictness").

use std::collections::BTreeMap;

use crate::crypto::{b64decode, fingerprint, verify_ml_dsa_65, verify_slh_dsa_sha2_128f};
use crate::json::{self, Value};
use crate::merkle;
use crate::trust::TrustSet;

/// Bundle format of scan/migrate runs.
pub const BUNDLE_VERSION: &str = "1.0";
/// Bundle format of remediation runs: 1.0 plus `subject`, `inference_leaf_count`
/// and one Merkle leaf per inference record.
pub const BUNDLE_VERSION_1_1: &str = "1.1";
/// Every bundle format this verifier accepts.
pub const SUPPORTED_BUNDLE_VERSIONS: [&str; 2] = [BUNDLE_VERSION, BUNDLE_VERSION_1_1];
pub const MERKLE_TREE: &str = "RFC6962-SHA3-256";
pub const SIG_DOMAIN: &[u8] = b"AEGIS-BUNDLE-v1\n";
pub const ANCHOR_PREFIX: &str = "AEGIS-REANCHOR-1";

/// Policy applied after authenticity. Defaults match the reference verifier.
#[derive(Clone, Debug, Default)]
pub struct BundlePolicy {
    /// Accept any verdict (authenticity only). Default: verdict must start with `SHIP`.
    pub any_verdict: bool,
    /// Require the SIGNED `mutation_gate.kill_rate` (a ratio in [0, 1]) to be at least this.
    pub min_mutation_score: Option<f64>,
}

/// Outcome of a verification. `ok` is the only field a caller needs to gate on.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub kind: &'static str,
    /// Authenticity checks, in evaluation order.
    pub checks: Vec<(&'static str, bool)>,
    /// Policy checks, evaluated only on the signed content.
    pub policy: Vec<(&'static str, bool)>,
    pub authentic: bool,
    pub ok: bool,
    pub verdict: Option<String>,
    pub signer_fingerprints: Vec<String>,
    pub error: Option<String>,
}

impl Report {
    fn new(kind: &'static str) -> Self {
        Report {
            kind,
            checks: Vec::new(),
            policy: Vec::new(),
            authentic: false,
            ok: false,
            verdict: None,
            signer_fingerprints: Vec::new(),
            error: None,
        }
    }
    fn failed(kind: &'static str, error: String) -> Self {
        Report {
            error: Some(error),
            ..Report::new(kind)
        }
    }
    fn finish(mut self) -> Self {
        self.authentic = !self.checks.is_empty() && self.checks.iter().all(|(_, ok)| *ok);
        self.ok = self.authentic && self.policy.iter().all(|(_, ok)| *ok);
        self
    }

    /// Machine-readable report as a JSON value.
    pub fn to_json(&self) -> Value {
        let mut m = BTreeMap::new();
        let flags = |v: &[(&str, bool)]| {
            Value::Object(
                v.iter()
                    .map(|(k, b)| (k.to_string(), Value::Bool(*b)))
                    .collect(),
            )
        };
        let opt = |s: &Option<String>| s.clone().map_or(Value::Null, Value::Str);
        m.insert(
            "result".into(),
            Value::Str(if self.ok { "VERIFIED" } else { "FAILED" }.into()),
        );
        m.insert("kind".into(), Value::Str(self.kind.into()));
        m.insert("authentic".into(), Value::Bool(self.authentic));
        m.insert("checks".into(), flags(&self.checks));
        m.insert("policy".into(), flags(&self.policy));
        m.insert("verdict".into(), opt(&self.verdict));
        m.insert(
            "signer_fingerprints".into(),
            Value::Array(
                self.signer_fingerprints
                    .iter()
                    .cloned()
                    .map(Value::Str)
                    .collect(),
            ),
        );
        m.insert("error".into(), opt(&self.error));
        Value::Object(m)
    }
}

/// `"AEGIS-BUNDLE-v1\n" || hex(SHA3-256(canonical_json(body)))`.
pub fn bundle_signing_message(body: &Value) -> Vec<u8> {
    let mut msg = SIG_DOMAIN.to_vec();
    msg.extend_from_slice(merkle::sha3_hex(&body.canonical()).as_bytes());
    msg
}

/// The bundle body: every field except `signature`.
pub fn bundle_body(bundle: &BTreeMap<String, Value>) -> Value {
    Value::Object(
        bundle
            .iter()
            .filter(|(k, _)| *k != "signature")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

/// Evidence leaves: canonical findings, then canonical plan steps.
pub fn evidence_leaves(inventory: &Value, plan: &Value) -> Option<Vec<Vec<u8>>> {
    let f = inventory.get("findings")?.as_array()?;
    let s = plan.get("steps")?.as_array()?;
    Some(f.iter().chain(s).map(Value::canonical).collect())
}

/// Format 1.1 leaves: findings, plan steps, then one canonical record per model call.
/// `None` unless `inference` is an array.
pub fn evidence_leaves_v11(
    inventory: &Value,
    plan: &Value,
    inference: &Value,
) -> Option<Vec<Vec<u8>>> {
    let mut leaves = evidence_leaves(inventory, plan)?;
    leaves.extend(inference.as_array()?.iter().map(Value::canonical));
    Some(leaves)
}

fn as_count(v: Option<&Value>) -> Option<usize> {
    match v {
        Some(Value::Int(s)) => s.parse::<usize>().ok(),
        _ => None,
    }
}

/// Verify a bundle file (bare bundle or `aegis-run.json` run record).
pub fn verify_bundle(bytes: &[u8], trust: &TrustSet, policy: &BundlePolicy) -> Report {
    match json::parse(bytes) {
        Ok(v) => verify_bundle_value(&v, trust, policy),
        Err(e) => Report::failed("bundle", e.to_string()),
    }
}

pub fn verify_bundle_value(doc: &Value, trust: &TrustSet, policy: &BundlePolicy) -> Report {
    let mut r = Report::new("bundle");
    let Some(top) = doc.as_object() else {
        return Report::failed("bundle", "document is not a JSON object".into());
    };
    let is_run = top.contains_key("bundle");
    let Some(b) = (if is_run {
        top.get("bundle").and_then(Value::as_object)
    } else {
        Some(top)
    }) else {
        return Report::failed("bundle", "`bundle` is not a JSON object".into());
    };
    let field = |k: &str| b.get(k).and_then(Value::as_str);

    let version = field("bundle_version");
    let v11 = version == Some(BUNDLE_VERSION_1_1);
    r.checks.push((
        "format_supported",
        version.is_some_and(|v| SUPPORTED_BUNDLE_VERSIONS.contains(&v))
            && field("merkle_tree") == Some(MERKLE_TREE),
    ));
    let sig = b.get("signature").and_then(Value::as_object);
    let sfield = |k: &str| sig.and_then(|s| s.get(k)).and_then(Value::as_str);
    r.checks
        .push(("signed", sfield("status") == Some("SIGNED")));

    let pk = sfield("public_key_b64").and_then(b64decode);
    let fp = pk.as_deref().map(fingerprint);
    r.checks.push((
        "signer_pinned",
        fp.as_deref().is_some_and(|f| trust.contains(f)),
    ));
    r.signer_fingerprints.extend(fp);
    let sig_bytes = sfield("signature_b64").and_then(b64decode);
    let body = bundle_body(b);
    let sig_ok = match (&pk, &sig_bytes) {
        (Some(pk), Some(s)) => verify_ml_dsa_65(pk, &bundle_signing_message(&body), s),
        _ => false,
    };
    r.checks.push(("ml_dsa_65_signature_over_bundle", sig_ok));

    if is_run {
        let present = |k: &str| top.get(k).filter(|v| **v != Value::Null);
        let (inv, plan) = (present("inventory"), present("plan"));
        if let Some(inv) = inv {
            r.checks.push((
                "inventory_hash_matches",
                Some(merkle::sha3_hex(&inv.canonical()).as_str()) == field("inventory_hash"),
            ));
        }
        if let Some(plan) = plan {
            r.checks.push((
                "plan_hash_matches",
                Some(merkle::sha3_hex(&plan.canonical()).as_str()) == field("plan_hash"),
            ));
        }
        if let (Some(inv), Some(plan)) = (inv, plan) {
            let leaves = if v11 {
                // Inference records are integrity-protected but never affect the verdict.
                // Stricter than the reference: `inference` must be present and an array,
                // and `inference_leaf_count` must be a JSON integer.
                let inference = top.get("inference");
                let n = inference.and_then(Value::as_array).map(<[Value]>::len);
                r.checks.push((
                    "inference_leaf_count_matches",
                    n.is_some() && n == as_count(b.get("inference_leaf_count")),
                ));
                inference.and_then(|i| evidence_leaves_v11(inv, plan, i))
            } else {
                evidence_leaves(inv, plan)
            };
            let root = leaves.as_deref().map(|l| hex::encode(merkle::root(l)));
            r.checks.push((
                "merkle_root_recomputed_matches",
                root.is_some() && root.as_deref() == field("merkle_root"),
            ));
            let count = as_count(b.get("leaf_count"));
            r.checks.push((
                "leaf_count_matches",
                leaves.is_some_and(|l| Some(l.len()) == count),
            ));
        }
    }

    r.verdict = field("verdict").map(str::to_owned);
    if !policy.any_verdict {
        r.policy.push((
            "verdict_is_ship",
            r.verdict.as_deref().is_some_and(|v| v.starts_with("SHIP")),
        ));
    }
    if let Some(min) = policy.min_mutation_score {
        let rate = b
            .get("mutation_gate")
            .and_then(|g| g.get("kill_rate"))
            .and_then(Value::as_f64);
        r.policy.push((
            "mutation_score_at_least_min",
            rate.is_some_and(|k| k >= min),
        ));
    }
    r.finish()
}

/// `AEGIS-REANCHOR-1|<sha3 hex>|<anchored_at_utc>|<label>`; `None` if a field contains `|`.
pub fn anchor_payload(evidence_sha3_hex: &str, anchored_at: &str, label: &str) -> Option<String> {
    if anchored_at.contains('|') || label.contains('|') {
        return None;
    }
    Some(format!(
        "{ANCHOR_PREFIX}|{evidence_sha3_hex}|{anchored_at}|{label}"
    ))
}

/// Verify a re-anchor record against the exact evidence bytes.
pub fn verify_anchor(anchor_bytes: &[u8], evidence: &[u8], trust: &TrustSet) -> Report {
    match json::parse(anchor_bytes) {
        Ok(v) => verify_anchor_value(&v, evidence, trust),
        Err(e) => Report::failed("anchor", e.to_string()),
    }
}

pub fn verify_anchor_value(anchor: &Value, evidence: &[u8], trust: &TrustSet) -> Report {
    let mut r = Report::new("anchor");
    if anchor.as_object().is_none() {
        return Report::failed("anchor", "document is not a JSON object".into());
    }
    let digest = merkle::sha3_hex(evidence);
    r.checks.push((
        "evidence_hash_matches",
        anchor.get("evidence_sha3_256").and_then(Value::as_str) == Some(digest.as_str()),
    ));
    // Missing label means "" (as in the reference); a missing or non-string time is an error.
    let label = match anchor.get("label") {
        None => Some(""),
        Some(v) => v.as_str(),
    };
    let expected = match (anchor.get("anchored_at_utc").and_then(Value::as_str), label) {
        (Some(t), Some(l)) => anchor_payload(&digest, t, l),
        _ => None,
    };
    r.checks.push((
        "payload_binds_evidence",
        expected.is_some() && anchor.get("payload").and_then(Value::as_str) == expected.as_deref(),
    ));
    let msg = expected.unwrap_or_default();
    type VerifyFn = fn(&[u8], &[u8], &[u8]) -> bool;
    let algs: [(&str, &str, &str, VerifyFn); 2] = [
        (
            "ml_dsa_65",
            "ml_dsa_65_key_trusted",
            "ml_dsa_65_valid",
            verify_ml_dsa_65,
        ),
        (
            "slh_dsa_sha2_128f",
            "slh_dsa_key_trusted",
            "slh_dsa_valid",
            verify_slh_dsa_sha2_128f,
        ),
    ];
    for (field, trusted_name, valid_name, verify) in algs {
        let get = |k: &str| {
            anchor
                .get(field)
                .and_then(|o| o.get(k))
                .and_then(Value::as_str)
                .and_then(b64decode)
        };
        let (pk, sig) = (get("public_key_b64"), get("signature_b64"));
        let fp = pk.as_deref().map(fingerprint);
        r.checks.push((
            trusted_name,
            fp.as_deref().is_some_and(|f| trust.contains(f)),
        ));
        r.signer_fingerprints.extend(fp);
        let valid = match (pk, sig) {
            (Some(pk), Some(sig)) => !msg.is_empty() && verify(&pk, msg.as_bytes(), &sig),
            _ => false,
        };
        r.checks.push((valid_name, valid));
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
