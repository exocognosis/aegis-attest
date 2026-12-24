//! Bundle format 1.5: the signed `system_gates` field (schema `aegis/system-gates/v1`).
//!
//! Every gate is judged from its signed numbers alone: a status that contradicts them is rejected
//! even when the bundle is validly signed. Mirrors the reference's shared block
//! (`system_gate_problems`, `system_gates_rejection`, `system_gates_evidence_problems`).

use std::collections::BTreeMap;

use crate::json::Value;
use crate::merkle::sha3_hex;
use crate::verify::BUNDLE_VERSION_1_5;

pub const SCHEMA: &str = "aegis/system-gates/v1";
pub const TAINT: &str = "taint_sinks_clean";
pub const FUZZ: &str = "state_equivalence_fuzz_runs";
pub const TRANSPORT: &str = "transport_boundary_check";
/// Exactly these gates must be present, sorted by name.
pub const GATE_NAMES: [&str; 3] = [FUZZ, TAINT, TRANSPORT];
const TAINT_SINK_KINDS: [&str; 4] = ["equality", "hash", "map_key", "size"];

/// A non-negative JSON integer. Floats and booleans never count; a value above `u128::MAX` is refused.
fn count(v: Option<&Value>) -> Option<u128> {
    match v {
        Some(Value::Int(s)) => s.parse().ok(),
        _ => None,
    }
}

fn hex64(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Python `str.strip()` whitespace: Unicode whitespace plus the separators U+001C to U+001F.
fn blank(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn status<'a>(gates: &'a Value, name: &str) -> Option<&'a str> {
    gates.get(name)?.get("status").and_then(Value::as_str)
}

/// `Err(why)` when a signed `system_gates` value is malformed or contradicts itself.
pub fn check(sg: Option<&Value>) -> Result<(), String> {
    let sg = sg
        .filter(|v| v.as_object().is_some())
        .ok_or("system_gates is not an object")?;
    if sg.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(format!("system_gates.schema is not {SCHEMA}"));
    }
    let gates = sg
        .get("gates")
        .and_then(Value::as_object)
        .ok_or("system_gates.gates is not an object")?;
    if !gates.keys().map(String::as_str).eq(GATE_NAMES) {
        return Err(format!(
            "system_gates.gates must hold exactly {}",
            GATE_NAMES.join(", ")
        ));
    }
    for (name, g) in gates {
        let passed = match g.get("status").and_then(Value::as_str) {
            Some("passed") => true,
            Some("failed") => false,
            Some("not_applicable") => {
                let reason = g.get("reason").and_then(Value::as_str);
                if reason.is_none_or(|r| r.chars().all(blank)) {
                    return Err(format!("{name}: not_applicable needs a reason"));
                }
                continue;
            }
            _ => return Err(format!("{name}: missing or unknown status")),
        };
        let supported = match name.as_str() {
            TAINT => taint(g),
            FUZZ => fuzz(g),
            _ => transport(g),
        }
        .map_err(|why| format!("{name}: {why}"))?;
        if passed != supported {
            return Err(format!("{name}: status contradicts its signed numbers"));
        }
    }
    Ok(())
}

const MALFORMED: &str = "malformed fields";

/// Whether the signed numbers support `passed`.
fn taint(g: &Value) -> Result<bool, &'static str> {
    let counts = g
        .get("counts")
        .and_then(Value::as_object)
        .filter(|c| c.keys().map(String::as_str).eq(TAINT_SINK_KINDS))
        .ok_or(MALFORMED)?;
    let sum = counts
        .values()
        .try_fold(0u128, |acc, v| acc.checked_add(count(Some(v))?))
        .ok_or(MALFORMED)?;
    let unresolved = count(g.get("unresolved")).ok_or(MALFORMED)?;
    let unparsed = count(g.get("files_unparsed")).ok_or(MALFORMED)?;
    count(g.get("files_scanned")).ok_or(MALFORMED)?;
    hex64(g.get("findings_sha3")).ok_or(MALFORMED)?;
    if unresolved != sum {
        return Err("unresolved != sum(counts)");
    }
    Ok(unresolved == 0 && unparsed == 0)
}

fn fuzz(g: &Value) -> Result<bool, &'static str> {
    let runs = g.get("runs").and_then(Value::as_array).ok_or(MALFORMED)?;
    let (mut ok_runs, mut seeded, mut unseeded) = (0u128, false, false);
    for r in runs {
        match r.get("regime").and_then(Value::as_str) {
            Some("seeded") if count(r.get("seed")).is_some() => seeded = true,
            Some("unseeded") if r.get("seed").is_none() => unseeded = true,
            _ => return Err(MALFORMED),
        }
        // A return code may be negative (killed by a signal) but must be a JSON integer.
        let (Some(Value::Bool(passed)), Some(Value::Int(_))) =
            (r.get("passed"), r.get("returncode"))
        else {
            return Err(MALFORMED);
        };
        ok_runs += u128::from(*passed);
    }
    let total = count(g.get("total_runs")).ok_or(MALFORMED)?;
    let passed = count(g.get("passed_runs")).ok_or(MALFORMED)?;
    let n = runs.len() as u128;
    if total != n || passed != ok_runs {
        return Err("total_runs/passed_runs do not match the runs");
    }
    Ok(ok_runs == n && seeded && unseeded)
}

fn transport(g: &Value) -> Result<bool, &'static str> {
    let caps = g
        .get("caps")
        .filter(|c| {
            c.as_object().is_some_and(|m| {
                !m.is_empty() && m.values().all(|v| count(Some(v)).is_some_and(|n| n > 0))
            })
        })
        .ok_or(MALFORMED)?;
    let caps_sha3 = hex64(g.get("caps_sha3")).ok_or(MALFORMED)?;
    let objects = g
        .get("objects")
        .and_then(Value::as_array)
        .ok_or(MALFORMED)?;
    let mut over = 0u128;
    for o in objects {
        o.get("sink").and_then(Value::as_str).ok_or(MALFORMED)?;
        let needed = count(o.get("needed")).ok_or(MALFORMED)?;
        let cap = count(o.get("cap")).ok_or(MALFORMED)?;
        over += u128::from(needed > cap);
    }
    let checked = count(g.get("objects_checked")).ok_or(MALFORMED)?;
    let violations = count(g.get("violations")).ok_or(MALFORMED)?;
    if caps_sha3 != sha3_hex(&caps.canonical()) {
        return Err("caps_sha3 does not match caps");
    }
    if checked != objects.len() as u128 || violations != over {
        return Err("objects_checked/violations do not match the objects");
    }
    Ok(over == 0)
}

/// The relying-party decision: `Err(why)` when the bundle's system gates do not support it.
///
/// A 1.5 bundle must carry a sound field, and its SHIP may not sit over a failed gate; the field is
/// malformed under any other version. `require` also rejects bundles without system gates and
/// gates marked `not_applicable`.
pub fn accept(bundle: &BTreeMap<String, Value>, require: bool) -> Result<(), String> {
    let sg = bundle.get("system_gates");
    if bundle.get("bundle_version").and_then(Value::as_str) != Some(BUNDLE_VERSION_1_5) {
        return match sg {
            Some(_) => Err("a system_gates field is malformed outside bundle format 1.5".into()),
            None if require => Err("this bundle format has no system gates (needs 1.5)".into()),
            None => Ok(()),
        };
    }
    check(sg)?;
    let Some(gates) = sg.and_then(|s| s.get("gates")) else {
        return Err("system_gates.gates is missing".into());
    };
    let any = |want: &str| GATE_NAMES.iter().any(|n| status(gates, n) == Some(want));
    let ship = bundle
        .get("verdict")
        .and_then(Value::as_str)
        .is_some_and(|v| v.starts_with("SHIP"));
    if ship && any("failed") {
        return Err("SHIP verdict with a failing system gate".into());
    }
    if require && any("failed") {
        return Err("a system gate failed, but every gate is required to pass".into());
    }
    if require && any("not_applicable") {
        return Err("a system gate is not applicable, but required".into());
    }
    Ok(())
}

/// Run-record check: the unsigned taint findings hash to what the bundle signs, and their number is
/// the signed `unresolved` count. Nothing to match when that gate is `not_applicable`.
pub fn evidence_matches(sg: Option<&Value>, evidence: Option<&Value>) -> bool {
    let Some(gates) = sg
        .and_then(|s| s.get("gates"))
        .filter(|g| g.as_object().is_some())
    else {
        return false;
    };
    let Some(evidence) = evidence.filter(|e| e.as_object().is_some()) else {
        return false;
    };
    let Some(g) = gates.get(TAINT).filter(|g| g.as_object().is_some()) else {
        // `check` already rejects a missing gate; there is nothing to compare here.
        return true;
    };
    if g.get("status").and_then(Value::as_str) == Some("not_applicable") {
        return true;
    }
    let Some(list) = evidence.get(TAINT).filter(|l| l.as_array().is_some()) else {
        return false;
    };
    let len = list.as_array().map_or(0, <[Value]>::len) as u128;
    hex64(g.get("findings_sha3")) == Some(sha3_hex(&list.canonical()).as_str())
        && count(g.get("unresolved")) == Some(len)
}
