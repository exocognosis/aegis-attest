#![allow(dead_code, clippy::unwrap_used)]

use std::collections::BTreeMap;

use aegis_attest_core::TrustSet;
use aegis_attest_core::json::{self, Value};

pub fn fixture_path(name: &str) -> String {
    format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}
pub fn bytes(name: &str) -> Vec<u8> {
    std::fs::read(fixture_path(name)).unwrap()
}
pub fn load(name: &str) -> Value {
    json::parse(&bytes(name)).unwrap()
}
pub fn fp(role: &str) -> String {
    load("trust.json")
        .get(role)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}
pub fn trust(roles: &[&str]) -> TrustSet {
    let mut t = TrustSet::new();
    for r in roles {
        t.add(&fp(r)).unwrap();
    }
    t
}
pub fn bundle_trust() -> TrustSet {
    trust(&["bundle_ml_dsa_65"])
}
pub fn anchor_trust() -> TrustSet {
    trust(&["anchor_ml_dsa_65", "anchor_slh_dsa_sha2_128f"])
}

pub fn obj(v: &Value) -> BTreeMap<String, Value> {
    v.as_object().unwrap().clone()
}
pub fn set(v: &Value, key: &str, new: Value) -> Value {
    let mut m = obj(v);
    m.insert(key.into(), new);
    Value::Object(m)
}
pub fn set_path(v: &Value, path: &[&str], new: Value) -> Value {
    match path {
        [] => new,
        [k] => set(v, k, new),
        [k, rest @ ..] => set(v, k, set_path(v.get(k).unwrap(), rest, new)),
    }
}
pub fn s(x: &str) -> Value {
    Value::Str(x.into())
}

/// Bit-flip each character of `s` at the given bit positions, keeping valid Unicode.
pub fn string_flips(s: &str, bits: &[u32]) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    for i in 0..chars.len() {
        for &b in bits {
            if let Some(c) = char::from_u32(chars[i] as u32 ^ (1 << b))
                && c != chars[i]
            {
                let mut v = chars.clone();
                v[i] = c;
                out.push(v.into_iter().collect());
            }
        }
    }
    if s.is_empty() {
        out.push("x".into());
    }
    out
}

/// Every value-level mutation of `v` (recursively), labelled by JSON path.
/// Mutations that leave the canonical bytes unchanged are dropped.
pub fn mutations(v: &Value, bits: &[u32]) -> Vec<(String, Value)> {
    let orig = v.canonical();
    let mut out = Vec::new();
    collect(v, "$", bits, &mut out);
    out.retain(|(_, m)| m.canonical() != orig);
    out
}

fn collect(v: &Value, path: &str, bits: &[u32], out: &mut Vec<(String, Value)>) {
    match v {
        Value::Null => {
            out.push((format!("{path}:null->false"), Value::Bool(false)));
            out.push((format!("{path}:null->0"), Value::Int("0".into())));
        }
        Value::Bool(b) => out.push((format!("{path}:bool"), Value::Bool(!b))),
        Value::Int(d) => {
            let mut c: Vec<u8> = d.clone().into_bytes();
            let last = c.len() - 1;
            c[last] = b'0' + ((c[last] - b'0') ^ 1);
            out.push((
                format!("{path}:int-lsd"),
                Value::Int(String::from_utf8(c).unwrap()),
            ));
            if d != "0" {
                let neg = d.strip_prefix('-').map_or(format!("-{d}"), str::to_string);
                out.push((format!("{path}:int-neg"), Value::Int(neg)));
            }
            out.push((
                format!("{path}:int->float"),
                Value::Float(d.parse().unwrap()),
            ));
        }
        Value::Float(f) => {
            out.push((
                format!("{path}:float-ulp"),
                Value::Float(f64::from_bits(f.to_bits() ^ 1)),
            ));
            out.push((format!("{path}:float-sign"), Value::Float(-f)));
        }
        Value::Str(x) => {
            for m in string_flips(x, bits) {
                out.push((format!("{path}:str-bit"), Value::Str(m)));
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                let mut sub = Vec::new();
                collect(x, &format!("{path}[{i}]"), bits, &mut sub);
                for (p, m) in sub {
                    let mut c = a.clone();
                    c[i] = m;
                    out.push((p, Value::Array(c)));
                }
                let mut c = a.clone();
                c.remove(i);
                out.push((format!("{path}[{i}]:drop"), Value::Array(c)));
                let mut c = a.clone();
                c.insert(i, x.clone());
                out.push((format!("{path}[{i}]:dup"), Value::Array(c)));
                if i + 1 < a.len() {
                    let mut c = a.clone();
                    c.swap(i, i + 1);
                    out.push((format!("{path}[{i}]:swap"), Value::Array(c)));
                }
            }
            let mut c = a.clone();
            c.push(Value::Null);
            out.push((format!("{path}:append"), Value::Array(c)));
        }
        Value::Object(m) => {
            for (k, x) in m {
                let sub_path = format!("{path}.{k}");
                let mut sub = Vec::new();
                collect(x, &sub_path, bits, &mut sub);
                for (p, mv) in sub {
                    let mut c = m.clone();
                    c.insert(k.clone(), mv);
                    out.push((p, Value::Object(c)));
                }
                let mut c = m.clone();
                c.remove(k);
                out.push((format!("{sub_path}:delete"), Value::Object(c.clone())));
                for nk in string_flips(k, &[0, 5]).into_iter().take(4) {
                    let mut c = c.clone();
                    c.insert(nk, x.clone());
                    out.push((format!("{sub_path}:rename"), Value::Object(c)));
                }
            }
            let mut c = m.clone();
            c.insert("x_injected".into(), Value::Bool(true));
            out.push((format!("{path}:inject"), Value::Object(c)));
        }
    }
}

/// Tally for "100% rejected" assertions.
#[derive(Default)]
pub struct Tally {
    pub name: &'static str,
    pub total: usize,
    pub accepted: Vec<String>,
}

impl Tally {
    pub fn new(name: &'static str) -> Self {
        Tally {
            name,
            ..Default::default()
        }
    }
    pub fn expect_rejected(&mut self, label: impl Into<String>, ok: bool) {
        self.total += 1;
        if ok {
            self.accepted.push(label.into());
        }
    }
    pub fn assert_all_rejected(&self) {
        println!(
            "{}: {} / {} tampered inputs rejected",
            self.name,
            self.total - self.accepted.len(),
            self.total
        );
        assert!(self.total > 0, "{}: no cases ran", self.name);
        assert!(
            self.accepted.is_empty(),
            "{}: {} tampered inputs ACCEPTED, e.g. {:?}",
            self.name,
            self.accepted.len(),
            &self.accepted[..self.accepted.len().min(10)]
        );
    }
}
