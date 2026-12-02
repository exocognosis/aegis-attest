//! Exit-code contract: 0 verified, 1 tamper/policy/parse failure, 2 usage.
#![allow(clippy::unwrap_used)]

use std::process::Command;

fn fx(name: &str) -> String {
    format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn fp(role: &str) -> String {
    let t = std::fs::read_to_string(fx("trust.json")).unwrap();
    let i = t.find(&format!("\"{role}\"")).unwrap();
    let rest = &t[i + role.len() + 2..];
    let start = rest.find('"').unwrap() + 1;
    rest[start..start + 64].to_string()
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_aegis-verify"))
        .args(args)
        .env_remove("AEGIS_TRUSTED_KEYS")
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

#[test]
fn verified_is_exit_0_with_json_report() {
    let b = fp("bundle_ml_dsa_65");
    let (code, out) = run(&[
        "bundle",
        &fx("run-ship.json"),
        "--trust",
        &b,
        "--min-mutation-score",
        "1.0",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"result\": \"VERIFIED\""));
    let (ml, slh) = (fp("anchor_ml_dsa_65"), fp("anchor_slh_dsa_sha2_128f"));
    let (code, _) = run(&[
        "anchor",
        &fx("evidence.bin.anchor.json"),
        &fx("evidence.bin"),
        "--trust",
        &ml,
        "--trust",
        &slh,
    ]);
    assert_eq!(code, 0);
    // fingerprints via env, upper-case accepted
    let out = Command::new(env!("CARGO_BIN_EXE_aegis-verify"))
        .args(["bundle", &fx("bundle-ship.json")])
        .env("AEGIS_TRUSTED_KEYS", format!(" ,{}", b.to_uppercase()))
        .status()
        .unwrap();
    assert_eq!(out.code(), Some(0));
}

#[test]
fn failures_are_exit_1() {
    let b = fp("bundle_ml_dsa_65");
    for args in [
        vec!["bundle", "HOLD"],
        vec!["bundle", "ATTACK"],
        vec!["bundle", "INVONLY", "--min-mutation-score", "0"],
        vec!["bundle", "NOTJSON"],
    ] {
        let file = match args[1] {
            "HOLD" => fx("run-hold.json"),
            "ATTACK" => fx("attack-resigned-own-key.json"),
            "INVONLY" => fx("run-inventory-only.json"),
            _ => fx("evidence.bin"),
        };
        let mut a: Vec<&str> = vec!["bundle", &file, "--trust", &b];
        if args[1] == "INVONLY" {
            a.extend(["--any-verdict", "--min-mutation-score", "0"]);
        }
        let (code, out) = run(&a);
        assert_eq!(code, 1, "{args:?}: {out}");
        assert!(out.contains("\"result\": \"FAILED\""));
    }
    let (ml, slh) = (fp("anchor_ml_dsa_65"), fp("anchor_slh_dsa_sha2_128f"));
    let (code, _) = run(&[
        "anchor",
        &fx("evidence.bin.anchor.json"),
        &fx("run-ship.json"),
        "--trust",
        &ml,
        "--trust",
        &slh,
    ]);
    assert_eq!(code, 1);
}

#[test]
fn usage_errors_are_exit_2() {
    let b = fp("bundle_ml_dsa_65");
    let ship = fx("run-ship.json");
    for args in [
        vec!["bundle", ship.as_str()],                      // no trust
        vec!["bundle", ship.as_str(), "--trust", &b[..40]], // key_id prefix, not a fingerprint
        vec!["bundle", ship.as_str(), "--trust", "zz"],     // not hex
        vec!["bundle", "/nonexistent/aegis-run.json", "--trust", &b], // missing file
        vec![
            "bundle",
            ship.as_str(),
            "--trust",
            &b,
            "--min-mutation-score",
            "95",
        ], // percent, not ratio
        vec![
            "bundle",
            ship.as_str(),
            "--trust",
            &b,
            "--min-mutation-score",
            "NaN",
        ],
        vec!["anchor", ship.as_str(), "--trust", &b], // missing evidence arg
        vec!["frobnicate"],
        vec![],
    ] {
        let (code, _) = run(&args);
        assert_eq!(code, 2, "{args:?}");
    }
}

#[test]
fn v12_scope_flags() {
    let b = fp("bundle_v12_ml_dsa_65");
    let pilot = fp("pilot_scope_v12_sha3");
    let run_f = fx("run-remediate-v12.json");
    let over = fx("run-remediate-v12-override.json");
    assert_eq!(
        run(&["bundle", &run_f, "--trust", &b, "--require-scope", &pilot]).0,
        0
    );
    assert_eq!(
        run(&[
            "bundle",
            &run_f,
            "--trust",
            &b,
            "--require-scope",
            &"ab".repeat(32)
        ])
        .0,
        1
    );
    let (code, out) = run(&["bundle", &over, "--trust", &b]);
    assert_eq!(code, 1);
    assert!(out.contains("\"scope_not_overridden\": false"), "{out}");
    assert_eq!(
        run(&["bundle", &over, "--trust", &b, "--allow-scope-override"]).0,
        0
    );
    assert_eq!(
        run(&["bundle", &run_f, "--trust", &b, "--require-scope", "abc"]).0,
        2
    );
}
