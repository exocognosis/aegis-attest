//! Bundle (formats 1.0 to 1.5) and re-anchor record (format 2) verification.
//!
//! Check names match the Python reference verifier (`tools/aegis-verify.py`) so
//! reports from both can be diffed. Checks this verifier adds on top of the
//! reference are listed in `docs/ATTESTATION-FORMAT.md` ("Verifier strictness").

use std::collections::BTreeMap;

use crate::crypto::{b64decode, fingerprint, verify_ml_dsa_65, verify_slh_dsa_sha2_128f};
use crate::json::{self, Value};
use crate::merkle;
use crate::system_gates;
use crate::trust::TrustSet;

/// Bundle format of scan/migrate runs.
pub const BUNDLE_VERSION: &str = "1.0";
/// Bundle format of remediation runs: 1.0 plus `subject`, `inference_leaf_count`
/// and one Merkle leaf per inference record.
pub const BUNDLE_VERSION_1_1: &str = "1.1";
/// Bundle format of remediation runs with eligibility: 1.1 plus the signed
/// `eligibility` object (finding ids, policy hash, pilot scope hash and override).
pub const BUNDLE_VERSION_1_2: &str = "1.2";
/// Bundle format 1.3: 1.2 plus the signed `rollout` record (`strategy` staged or cutover).
pub const BUNDLE_VERSION_1_3: &str = "1.3";
/// Bundle format 1.4: 1.3 plus the signed `baseline_failures` list (tests tolerated as already
/// failing before the patch). Verifies only when the relying party opts in (`--max-baseline-failures`).
pub const BUNDLE_VERSION_1_4: &str = "1.4";
/// Bundle format 1.5: 1.3 plus the signed `system_gates` results (see [`crate::system_gates`]).
/// `baseline_failures` stays optional and is judged as in 1.4.
pub const BUNDLE_VERSION_1_5: &str = "1.5";
/// Every bundle format this verifier accepts, oldest first (each extends the previous one).
pub const SUPPORTED_BUNDLE_VERSIONS: [&str; 6] = [
    BUNDLE_VERSION,
    BUNDLE_VERSION_1_1,
    BUNDLE_VERSION_1_2,
    BUNDLE_VERSION_1_3,
    BUNDLE_VERSION_1_4,
    BUNDLE_VERSION_1_5,
];

/// True when `version` is a known format at or after `first` (reference: `_since`).
fn since(version: Option<&str>, first: &str) -> bool {
    let idx = |v: &str| SUPPORTED_BUNDLE_VERSIONS.iter().position(|x| *x == v);
    match (version.and_then(idx), idx(first)) {
        (Some(v), Some(f)) => v >= f,
        _ => false,
    }
}

/// Rollout strategy a relying party requires (reference: `--require-rollout staged|cutover|any`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RolloutRequirement {
    /// Signed `rollout.strategy` is `staged`.
    Staged,
    /// Signed `rollout.strategy` is `cutover`.
    Cutover,
    /// Either of the two.
    Any,
}
pub const MERKLE_TREE: &str = "RFC6962-SHA3-256";
pub const SIG_DOMAIN: &[u8] = b"AEGIS-BUNDLE-v1\n";
pub const ANCHOR_PREFIX: &str = "AEGIS-REANCHOR-1";

/// Policy applied after authenticity. Defaults match the reference verifier.
#[derive(Clone, Debug, Default)]
pub struct BundlePolicy {
    /// Accept any verdict (authenticity only). Default: verdict must start with `SHIP`.
    pub any_verdict: bool,
    /// Require the signed mutation score, `killed / (total_mutants - len(equivalent_mutants))`,
    /// to be at least this ratio in [0, 1] (`policy_mutation_score`).
    pub min_mutation_score: Option<f64>,
    /// Require at least this many judged mutants, `total_mutants - len(equivalent_mutants)`
    /// (`policy_min_mutants`).
    pub min_mutants: Option<u64>,
    /// Allow at most this many human-marked equivalent mutants (`policy_max_equivalent`).
    pub max_equivalent: Option<u64>,
    /// Require `subject.base.git_commit` to start with this lowercase hex prefix
    /// (at least 7 characters; `policy_base_commit`). Format 1.0 bundles have no subject and fail.
    pub base_commit: Option<String>,
    /// Accept a 1.2 or later bundle whose signed `eligibility.scope.override` is true.
    /// Default: such a bundle fails (reference: `--allow-scope-override`).
    pub allow_scope_override: bool,
    /// Pilot verification: require a 1.2 or later bundle signed under exactly this scope hash
    /// (64 lowercase hex). 1.0 and 1.1 bundles never match (reference: `--require-scope`).
    pub require_scope: Option<String>,
    /// Require a format 1.3 or later bundle whose signed `rollout.strategy` matches
    /// (`policy_rollout`). Older bundles fail only this check.
    pub require_rollout: Option<RolloutRequirement>,
    /// Most tolerated baseline failures to accept (`policy_baseline_failures`). `None` is 0: a
    /// format 1.4 bundle (or any bundle carrying `baseline_failures`) verifies only when the
    /// relying party opts in. Bundles without the field count as 0.
    pub max_baseline_failures: Option<u64>,
    /// Require a format 1.5 bundle in which every system gate passed; `not_applicable` gates and
    /// older bundles fail (`policy_system_gates`, reference: `--require-system-gates`).
    pub require_system_gates: bool,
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
    pub(crate) fn new(kind: &'static str) -> Self {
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
    pub(crate) fn failed(kind: &'static str, error: String) -> Self {
        Report {
            error: Some(error),
            ..Report::new(kind)
        }
    }
    pub(crate) fn finish(mut self) -> Self {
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
    let v12 = since(version, BUNDLE_VERSION_1_2);
    let v11 = since(version, BUNDLE_VERSION_1_1);
    r.checks.push((
        "known_bundle_version",
        version.is_some_and(|v| SUPPORTED_BUNDLE_VERSIONS.contains(&v)),
    ));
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

    let overridden = if v12 {
        check_eligibility(top, b, is_run, &mut r)
    } else {
        false
    };

    let baseline_present =
        version == Some(BUNDLE_VERSION_1_4) || b.contains_key("baseline_failures");
    let baseline_ok = baseline_failures_ok(b);
    if baseline_present {
        r.checks
            .push(("baseline_failures_well_formed", baseline_ok.is_some()));
    }

    let v15 = version == Some(BUNDLE_VERSION_1_5);
    let gates = b.get("system_gates");
    if v15 || gates.is_some() {
        r.checks.push((
            "system_gates_present",
            v15 && gates.is_some_and(|g| g.as_object().is_some()),
        ));
        r.checks.push((
            "system_gates_consistent",
            system_gates::check(gates).is_ok(),
        ));
        r.checks.push((
            "system_gates_support_verdict",
            system_gates::accept(b, false).is_ok(),
        ));
        if is_run {
            r.checks.push((
                "system_gates_evidence_matches",
                system_gates::evidence_matches(gates, top.get("system_gates_evidence")),
            ));
        }
    }

    r.verdict = field("verdict").map(str::to_owned);
    if v12 && !policy.allow_scope_override {
        r.policy.push(("scope_not_overridden", !overridden));
    }
    if let Some(want) = &policy.require_scope {
        let got = b
            .get("eligibility")
            .and_then(|e| e.get("scope"))
            .and_then(|s| s.get("sha3"))
            .and_then(Value::as_str);
        r.policy.push((
            "required_scope_matches",
            v12 && got.is_some_and(|g| g.eq_ignore_ascii_case(want)),
        ));
    }
    if !policy.any_verdict {
        r.policy.push((
            "verdict_is_ship",
            r.verdict.as_deref().is_some_and(|v| v.starts_with("SHIP")),
        ));
    }
    relying_party_policy(b, policy, &mut r);
    rollout_policy(b, policy, &mut r);
    // Evaluated for a 1.4 bundle and for a `baseline_failures` field under any version (default
    // cap 0); otherwise only when the relying party passed a cap, and then trivially true.
    if baseline_present {
        let cap = policy.max_baseline_failures.unwrap_or(0);
        r.policy.push((
            "policy_baseline_failures",
            baseline_ok.is_some_and(|count| count <= u128::from(cap)),
        ));
    } else if policy.max_baseline_failures.is_some() {
        r.policy.push(("policy_baseline_failures", true));
    }
    if policy.require_system_gates {
        r.policy
            .push(("policy_system_gates", system_gates::accept(b, true).is_ok()));
    }
    r.finish()
}

/// Signed `mutation_gate`: (killed, total_mutants, number of equivalent mutants).
/// Counts must be JSON integers; `equivalent_mutants` may be missing or null (0) or an array.
fn gate_counts(gate: Option<&Value>) -> (Option<i128>, Option<i128>, Option<i128>) {
    let Some(g) = gate.filter(|g| g.as_object().is_some()) else {
        return (None, None, None);
    };
    let int = |k: &str| match g.get(k) {
        Some(Value::Int(s)) => s.parse::<i128>().ok(),
        _ => None,
    };
    let eq = match g.get("equivalent_mutants") {
        None | Some(Value::Null) => Some(0),
        Some(Value::Array(a)) => Some(a.len() as i128),
        _ => None,
    };
    (int("killed"), int("total_mutants"), eq)
}

/// `killed / (total_mutants - len(equivalent_mutants))`, or `None` when the gate is
/// missing, malformed, has no judged mutants, or claims more kills than judged mutants.
pub fn mutation_score(gate: Option<&Value>) -> Option<f64> {
    let (Some(killed), Some(total), Some(eq)) = gate_counts(gate) else {
        return None;
    };
    let judged = total - eq;
    (judged > 0 && (0..=judged).contains(&killed)).then_some(killed as f64 / judged as f64)
}

/// Formats 1.4 and 1.5: the signed list of tests tolerated as already failing is well formed and
/// self-consistent. Returns its `count` when so. Malformed under any other version. Needs an object with `tests` a sorted list of unique strings, `count` a JSON integer
/// equal to `len(tests) > 0`, and `sha3` the lowercase hex SHA3-256 of `canonical_json(tests)`.
fn baseline_failures_ok(b: &BTreeMap<String, Value>) -> Option<u128> {
    if !matches!(
        b.get("bundle_version").and_then(Value::as_str),
        Some(BUNDLE_VERSION_1_4 | BUNDLE_VERSION_1_5)
    ) {
        return None;
    }
    let bf = b
        .get("baseline_failures")
        .filter(|v| v.as_object().is_some())?;
    let tests = bf.get("tests")?;
    let list = tests.as_array()?;
    let strs: Vec<&str> = list.iter().map(Value::as_str).collect::<Option<_>>()?;
    // strictly increasing: sorted and unique (UTF-8 byte order is code point order)
    let sorted_unique = strs.windows(2).all(|w| w[0] < w[1]);
    let Some(Value::Int(count)) = bf.get("count") else {
        return None;
    };
    let n = strs.len();
    let well_formed = sorted_unique
        && n > 0
        && *count == n.to_string()
        && bf.get("sha3").and_then(Value::as_str)
            == Some(merkle::sha3_hex(&tests.canonical()).as_str());
    well_formed.then_some(n as u128)
}

/// `--require-rollout` (reference: `policy_rollout`): a 1.3+ bundle whose signed
/// `rollout.strategy` is staged or cutover as asked.
fn rollout_policy(b: &BTreeMap<String, Value>, policy: &BundlePolicy, r: &mut Report) {
    let Some(want) = policy.require_rollout else {
        return;
    };
    let version = b.get("bundle_version").and_then(Value::as_str);
    let ro = b.get("rollout").filter(|v| v.as_object().is_some());
    let strategy = ro.and_then(|ro| ro.get("strategy")).and_then(Value::as_str);
    let ok = since(version, BUNDLE_VERSION_1_3)
        && match want {
            RolloutRequirement::Staged => strategy == Some("staged"),
            RolloutRequirement::Cutover => strategy == Some("cutover"),
            RolloutRequirement::Any => matches!(strategy, Some("staged" | "cutover")),
        };
    r.policy.push(("policy_rollout", ok));
}

/// Relying-party policy flags (reference: PR #29), over signed fields only.
fn relying_party_policy(b: &BTreeMap<String, Value>, policy: &BundlePolicy, r: &mut Report) {
    let gate = b.get("mutation_gate");
    if let Some(min) = policy.min_mutation_score {
        r.policy.push((
            "policy_mutation_score",
            mutation_score(gate).is_some_and(|s| s >= min),
        ));
    }
    let (_, total, eq) = gate_counts(gate);
    if let Some(max) = policy.max_equivalent {
        r.policy.push((
            "policy_max_equivalent",
            eq.is_some_and(|e| e <= i128::from(max)),
        ));
    }
    if let Some(min) = policy.min_mutants {
        let judged = match (total, eq) {
            (Some(t), Some(e)) => t - e,
            _ => -1,
        };
        r.policy
            .push(("policy_min_mutants", judged >= i128::from(min)));
    }
    if let Some(want) = &policy.base_commit {
        let got = b
            .get("subject")
            .and_then(|s| s.get("base"))
            .and_then(|s| s.get("git_commit"))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let want = want.to_ascii_lowercase();
        r.policy.push((
            "policy_base_commit",
            want.len() >= 7 && got.is_some_and(|g| g.starts_with(&want)),
        ));
    }
}

/// Format 1.2 eligibility checks. Returns whether the signed scope was overridden
/// (fails closed: any `override` value other than a missing field or `false` counts).
///
/// Stricter than the reference: ids and rules must be non-empty strings, the policy id
/// must be a string, and inventory finding ids referenced by eligibility must be unique.
fn check_eligibility(
    top: &BTreeMap<String, Value>,
    b: &BTreeMap<String, Value>,
    is_run: bool,
    r: &mut Report,
) -> bool {
    let Some(el) = b.get("eligibility").filter(|e| e.as_object().is_some()) else {
        r.checks.push(("eligibility_present", false));
        return false;
    };
    let pol = el.get("policy");
    let scope = el.get("scope");
    let pget = |k: &str| pol.and_then(|p| p.get(k));
    let sget = |k: &str| scope.and_then(|s| s.get(k));
    let subject_policy = b.get("subject").and_then(|s| s.get("policy"));
    r.checks.push((
        "eligibility_policy_matches_subject",
        pget("id").and_then(Value::as_str).is_some() && pget("id") == subject_policy,
    ));

    let findings = el.get("findings").and_then(Value::as_array).unwrap_or(&[]);
    let pairs: Option<Vec<(&str, &str)>> = findings
        .iter()
        .map(|f| {
            let id = f
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?;
            let rule = f
                .get("rule")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?;
            Some((id, rule))
        })
        .collect();
    let unique = pairs.as_ref().is_some_and(|p| {
        let ids: std::collections::BTreeSet<_> = p.iter().map(|x| x.0).collect();
        !p.is_empty() && ids.len() == p.len()
    });
    r.checks.push(("eligibility_has_findings", unique));

    if is_run {
        let present = |k: &str| top.get(k).filter(|v| **v != Value::Null);
        if let Some(inv) = present("inventory") {
            let inv_findings = inv.get("findings").and_then(Value::as_array).unwrap_or(&[]);
            let in_inventory = pairs.as_ref().is_some_and(|p| {
                p.iter().all(|(id, rule)| {
                    let mut hits = inv_findings
                        .iter()
                        .filter(|f| f.get("id").and_then(Value::as_str) == Some(id));
                    match (hits.next(), hits.next()) {
                        (Some(f), None) => f.get("rule").and_then(Value::as_str) == Some(rule),
                        _ => false,
                    }
                })
            });
            r.checks
                .push(("eligibility_findings_in_inventory", in_inventory));
        }
        if let Some(def) = present("policy_definition") {
            let ok = Some(merkle::sha3_hex(&def.canonical()).as_str())
                == pget("sha3").and_then(Value::as_str)
                && def.get("id").is_some()
                && def.get("id") == pget("id")
                && def.get("language").is_some()
                && def.get("language") == pget("language");
            r.checks.push(("policy_hash_matches", ok));
        }
        if let Some(doc) = present("scope_document") {
            let ok = Some(merkle::sha3_hex(&doc.canonical()).as_str())
                == sget("sha3").and_then(Value::as_str)
                && doc.get("scope").is_some()
                && doc.get("scope") == sget("id")
                && doc.get("version").is_some()
                && doc.get("version") == sget("version");
            r.checks.push(("scope_hash_matches", ok));
        }
    }
    !matches!(sget("override"), None | Some(Value::Bool(false)))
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
