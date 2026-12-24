//! Cross-implementation agreement: every case in fixtures/differential/corpus.json is verified
//! by Rust and must reach the same verdict the Python reference (tools/aegis-verify.py on
//! aegis-pqc main) recorded. Regenerate with fixtures/differential/record_python.py.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use aegis_attest_core::TrustSet;
use aegis_attest_core::anchor3::{parse_utc, verify_reanchor_artifact_value};
use aegis_attest_core::crypto::{b64decode, b64encode};
use aegis_attest_core::json::Value;
use aegis_attest_core::verify::{
    BundlePolicy, Report, RolloutRequirement, verify_anchor_value, verify_bundle_value,
};

fn pin(x: &str) -> String {
    if let Some(f) = x.strip_prefix('@') {
        return String::from_utf8(bytes(f))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_lowercase();
    }
    load("trust.json")
        .get(x)
        .and_then(Value::as_str)
        .unwrap_or(x)
        .to_lowercase()
}
fn pins(v: Option<&Value>) -> TrustSet {
    let mut t = TrustSet::new();
    for x in v.and_then(Value::as_array).unwrap_or(&[]) {
        t.add(&pin(x.as_str().unwrap())).unwrap();
    }
    t
}

/// Replace the value at `path` (keys or array indices) using `f`; `None` from `f` deletes it.
fn edit(doc: &Value, path: &[Value], f: &dyn Fn(Option<&Value>) -> Option<Value>) -> Value {
    let Some((head, rest)) = path.split_first() else {
        return f(Some(doc)).unwrap();
    };
    match (doc, head) {
        (Value::Object(m), Value::Str(k)) => {
            let mut m = m.clone();
            let new = if rest.is_empty() {
                f(m.get(k))
            } else {
                Some(edit(m.get(k).unwrap(), rest, f))
            };
            match new {
                Some(v) => m.insert(k.clone(), v),
                None => m.remove(k),
            };
            Value::Object(m)
        }
        (Value::Array(a), Value::Int(i)) => {
            let i: usize = i.parse().unwrap();
            let mut a = a.clone();
            if rest.is_empty() {
                match f(a.get(i)) {
                    Some(v) => a[i] = v,
                    None => {
                        a.remove(i);
                    }
                }
            } else {
                a[i] = edit(&a[i], rest, f);
            }
            Value::Array(a)
        }
        _ => panic!("bad path"),
    }
}

fn get<'a>(doc: &'a Value, path: &[Value]) -> &'a Value {
    path.iter().fold(doc, |d, p| match (d, p) {
        (Value::Object(m), Value::Str(k)) => m.get(k).unwrap(),
        (Value::Array(a), Value::Int(i)) => &a[i.parse::<usize>().unwrap()],
        _ => panic!("bad path"),
    })
}

fn apply(mut doc: Value, ops: &[Value]) -> Value {
    for op in ops {
        let arr = |k: &str| op.get(k).and_then(Value::as_array);
        if let Some(path) = arr("set") {
            let v = op.get("value").unwrap().clone();
            doc = edit(&doc, path, &|_| Some(v.clone()));
        } else if let Some(path) = arr("delete") {
            doc = edit(&doc, path, &|_| None);
        } else if let Some(path) = arr("flip_b64") {
            let bit: usize = match op.get("bit").unwrap() {
                Value::Int(s) => s.parse().unwrap(),
                _ => panic!(),
            };
            doc = edit(&doc, path, &|v| {
                let mut raw = b64decode(v.unwrap().as_str().unwrap()).unwrap();
                raw[bit / 8] ^= 1 << (bit % 8);
                Some(s(&b64encode(&raw)))
            });
        } else if let Some(src) = op.get("swap_from").and_then(Value::as_str) {
            let path = arr("path").unwrap();
            let v = get(&load(src), path).clone();
            doc = edit(&doc, path, &|_| Some(v.clone()));
        } else {
            panic!("unknown op {op:?}");
        }
    }
    doc
}

fn evidence(case: &Value) -> Vec<u8> {
    let Some(f) = case.get("evidence").and_then(Value::as_str) else {
        return Vec::new();
    };
    let mut e = bytes(f);
    if let Some(Value::Int(i)) = case.get("evidence_flip_byte") {
        e[i.parse::<usize>().unwrap()] ^= 1;
    }
    if let Some(a) = case.get("evidence_append").and_then(Value::as_str) {
        e.extend_from_slice(a.as_bytes());
    }
    e
}

fn rust_verdict(case: &Value) -> Report {
    let doc = apply(
        load(case.get("base").unwrap().as_str().unwrap()),
        case.get("ops").unwrap().as_array().unwrap(),
    );
    let trust = pins(case.get("trust"));
    let flag = |k: &str| case.get("flags").and_then(|f| f.get(k));
    let int = |k: &str| match flag(k) {
        Some(Value::Int(s)) => Some(s.parse::<u64>().unwrap()),
        _ => None,
    };
    match case.get("kind").unwrap().as_str().unwrap() {
        "bundle" => {
            let policy = BundlePolicy {
                any_verdict: flag("any_verdict") == Some(&Value::Bool(true)),
                allow_scope_override: flag("allow_scope_override") == Some(&Value::Bool(true)),
                require_scope: flag("require_scope").map(|v| pin(v.as_str().unwrap())),
                min_mutation_score: flag("min_mutation_score").and_then(Value::as_f64),
                min_mutants: int("min_mutants"),
                max_equivalent: int("max_equivalent"),
                base_commit: flag("base_commit").map(|v| v.as_str().unwrap().to_lowercase()),
                require_rollout: flag("require_rollout").map(|v| match v.as_str().unwrap() {
                    "staged" => RolloutRequirement::Staged,
                    "cutover" => RolloutRequirement::Cutover,
                    "any" => RolloutRequirement::Any,
                    other => panic!("bad require_rollout {other}"),
                }),
                max_baseline_failures: int("max_baseline_failures"),
                require_system_gates: flag("require_system_gates") == Some(&Value::Bool(true)),
            };
            verify_bundle_value(&doc, &trust, &policy)
        }
        "anchor" => verify_anchor_value(&doc, &evidence(case), &trust),
        _ => {
            let cutoff = flag("not_after").map(|v| parse_utc(v.as_str().unwrap()).unwrap());
            verify_reanchor_artifact_value(
                &doc,
                &evidence(case),
                &trust,
                &pins(case.get("classical")),
                cutoff,
            )
        }
    }
}

#[test]
fn rust_and_python_verdicts_agree_on_every_case() {
    let corpus = load("differential/corpus.json");
    let cases = corpus.get("cases").unwrap().as_array().unwrap();
    let mut diverge = 0;
    let (mut agree, mut accepted, mut disagree, mut name_diffs) = (0, 0, Vec::new(), Vec::new());
    for case in cases {
        let name = case.get("name").unwrap().as_str().unwrap();
        let py = case.get("python").unwrap();
        let py_ok = py.get("ok") == Some(&Value::Bool(true));
        // A documented difference records the verdict Rust must reach instead (never a laxer one).
        if let Some(want) = case.get("rust_ok") {
            assert!(case.get("divergence").is_some() && py_ok, "{name}");
            assert_eq!(
                want,
                &Value::Bool(false),
                "{name}: Rust may only be stricter"
            );
            assert!(!rust_verdict(case).ok, "{name}");
            diverge += 1;
            continue;
        }
        let r = rust_verdict(case);
        if r.ok == py_ok {
            agree += 1;
            accepted += usize::from(r.ok);
        } else {
            let failed: Vec<_> = r
                .checks
                .iter()
                .chain(&r.policy)
                .filter(|c| !c.1)
                .map(|c| c.0)
                .collect();
            disagree.push(format!(
                "{name}: rust ok={} failed={failed:?}; python {py:?}",
                r.ok
            ));
        }
        if py.get("crashed").is_none() {
            names_agree(name, py, &r, &mut name_diffs);
        }
        // where Python recorded named failures, Rust must fail at least one check too
        if !py_ok && py.get("crashed").is_none() {
            assert!(!r.ok, "{name}");
        }
    }
    println!(
        "differential: {agree}/{} cases agree ({accepted} accepted by both), {diverge} documented as stricter in Rust",
        cases.len()
    );
    assert!(cases.len() >= 480, "corpus too small: {}", cases.len());
    assert!(
        disagree.is_empty(),
        "{} disagreements:\n{}",
        disagree.len(),
        disagree.join("\n")
    );
    assert!(
        name_diffs.is_empty(),
        "check names differ:\n{}",
        name_diffs.join("\n")
    );
}

/// Failing check names must match the reference, modulo these documented differences:
/// - Rust-only checks: `format_supported`, `leaf_count_matches` (stricter), `verdict_is_ship`
///   (Python keeps the verdict as a string), `scope_not_overridden` (Python: `scope_override: true`).
/// - Python sets every `classical_*` check to false when one decode step raises; Rust evaluates
///   each independently, so Python may list extra `classical_*` names when
///   `classical_signature_still_valid` fails in both.
fn names_agree(name: &str, py: &Value, r: &Report, diffs: &mut Vec<String>) {
    use std::collections::BTreeSet;
    let rust: BTreeSet<&str> = r
        .checks
        .iter()
        .chain(&r.policy)
        .filter(|c| !c.1)
        .map(|c| c.0)
        .collect();
    let pyf: BTreeSet<&str> = py
        .get("failed")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let mut rust_only: BTreeSet<&str> = rust.difference(&pyf).copied().collect();
    rust_only
        .retain(|k| !["format_supported", "leaf_count_matches", "verdict_is_ship"].contains(k));
    // Python compares a float count such as 0.0 equal to 0; both already reject the malformed gate.
    if rust.contains("system_gates_consistent") && pyf.contains("system_gates_consistent") {
        rust_only.remove("system_gates_evidence_matches");
    }
    if rust_only.remove("scope_not_overridden")
        && py.get("scope_override") != Some(&Value::Bool(true))
    {
        rust_only.insert("scope_not_overridden (python did not flag an override)");
    }
    let cascade = rust.contains("classical_signature_still_valid");
    let py_only: Vec<&str> = pyf
        .difference(&rust)
        .copied()
        .filter(|k| !(cascade && k.starts_with("classical_")))
        .collect();
    if !rust_only.is_empty() || !py_only.is_empty() {
        diffs.push(format!(
            "{name}: python-only {py_only:?} rust-only {rust_only:?}"
        ));
    }
}
