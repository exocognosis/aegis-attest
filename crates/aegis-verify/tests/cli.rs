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
        .env_remove("AEGIS_CLASSICAL_TRUSTED_KEYS")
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

#[test]
fn v13_v14_airlock_and_rollout_baseline_flags() {
    const SCOPE: &str = "c078c8fa842a01b16129036b6a14551db92cba39dffe8dbbb332b8dac5b888a1";
    // the real airlock 1.3 SHIP bundle, pinned and scope-bound
    let air = fx("real-airlock-v13-wi-8844c294.json");
    let a = fp("real_airlock_v13_ml_dsa_65");
    assert_eq!(
        run(&["bundle", &air, "--trust", &a, "--require-scope", SCOPE]).0,
        0
    );
    let (code, out) = run(&["bundle", &air, "--trust", &a, "--require-rollout", "staged"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"policy_rollout\": true"), "{out}");
    let (code, out) = run(&[
        "bundle",
        &air,
        "--trust",
        &a,
        "--require-rollout",
        "cutover",
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("\"policy_rollout\": false"), "{out}");
    assert_eq!(
        run(&["bundle", &air, "--trust", &a, "--require-rollout", "any"]).0,
        0
    );
    assert_eq!(
        run(&["bundle", &air, "--trust", &a, "--require-rollout", "both"]).0,
        2
    );
    assert_eq!(
        run(&["bundle", &air, "--trust", &a, "--require-rollout"]).0,
        2
    );
    // a bundle older than 1.3 fails only --require-rollout
    let v12 = fx("run-remediate-v12.json");
    let b12 = fp("bundle_v12_ml_dsa_65");
    assert_eq!(run(&["bundle", &v12, "--trust", &b12]).0, 0);
    assert_eq!(
        run(&["bundle", &v12, "--trust", &b12, "--require-rollout", "any"]).0,
        1
    );

    // 1.4: fails by default (cap 0), verifies once the cap covers the tolerated count
    let v14 = fx("run-remediate-v14.json");
    let b = fp("bundle_v13_ml_dsa_65");
    let (code, out) = run(&["bundle", &v14, "--trust", &b]);
    assert_eq!(code, 1);
    assert!(out.contains("\"policy_baseline_failures\": false"), "{out}");
    assert!(
        out.contains("\"baseline_failures_well_formed\": true"),
        "{out}"
    );
    assert_eq!(
        run(&[
            "bundle",
            &v14,
            "--trust",
            &b,
            "--max-baseline-failures",
            "0"
        ])
        .0,
        1
    );
    assert_eq!(
        run(&[
            "bundle",
            &v14,
            "--trust",
            &b,
            "--max-baseline-failures",
            "1"
        ])
        .0,
        1
    );
    assert_eq!(
        run(&[
            "bundle",
            &v14,
            "--trust",
            &b,
            "--max-baseline-failures",
            "2"
        ])
        .0,
        0
    );
    // a malformed list fails whatever the cap
    let bad = fx("run-remediate-v14-bad-sha3.json");
    assert_eq!(
        run(&[
            "bundle",
            &bad,
            "--trust",
            &b,
            "--max-baseline-failures",
            "99"
        ])
        .0,
        1
    );
    // usage errors
    assert_eq!(
        run(&[
            "bundle",
            &v14,
            "--trust",
            &b,
            "--max-baseline-failures",
            "-1"
        ])
        .0,
        2
    );
    assert_eq!(
        run(&[
            "bundle",
            &v14,
            "--trust",
            &b,
            "--max-baseline-failures",
            "x"
        ])
        .0,
        2
    );
    assert_eq!(
        run(&["bundle", &v14, "--trust", &b, "--max-baseline-failures"]).0,
        2
    );
}

#[test]
fn policy_flags_and_known_vectors() {
    let signer = std::fs::read_to_string(fx("verify/trusted-signer.txt"))
        .unwrap()
        .trim()
        .to_string();
    let scope = std::fs::read_to_string(fx("verify/scope-sha3.txt"))
        .unwrap()
        .trim()
        .to_string();
    let good = fx("verify/good/aegis-run.json");
    assert_eq!(
        run(&[
            "bundle",
            &good,
            "--trust",
            &signer,
            "--require-scope",
            &scope
        ])
        .0,
        0
    );
    for bad in [
        "edited-signed-field",
        "edited-inventory",
        "edited-scope-document",
        "unpinned-signer",
    ] {
        let f = fx(&format!("verify/bad/{bad}.json"));
        assert_eq!(
            run(&["bundle", &f, "--trust", &signer, "--require-scope", &scope]).0,
            1,
            "{bad}"
        );
    }
    assert_eq!(
        run(&[
            "bundle",
            &good,
            "--trust",
            &signer,
            "--min-mutants",
            "1",
            "--max-equivalent",
            "0"
        ])
        .0,
        0
    );
    assert_eq!(
        run(&[
            "bundle",
            &good,
            "--trust",
            &signer,
            "--min-mutants",
            "100000"
        ])
        .0,
        1
    );
    // git_commit is null in the qualification run, so any base-commit policy fails
    let (code, out) = run(&[
        "bundle",
        &good,
        "--trust",
        &signer,
        "--base-commit",
        "0123456",
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("\"policy_base_commit\": false"), "{out}");
    for bad in [
        vec!["--base-commit", "012345"],
        vec!["--base-commit", "xyzxyzx"],
        vec!["--min-mutants", "-1"],
        vec!["--max-equivalent", "a"],
    ] {
        let mut a = vec!["bundle", good.as_str(), "--trust", &signer];
        a.extend(bad.iter().copied());
        assert_eq!(run(&a).0, 2, "{bad:?}");
    }
}

#[test]
fn reanchor_artifact_exit_codes() {
    let (ml, slh, cl) = (
        fp("anchor3_ml_dsa_65"),
        fp("anchor3_slh_dsa_sha2_128f"),
        fp("anchor3_classical_ed25519"),
    );
    let art = fx("anchor3/sbom.cdx.json");
    let rec = fx("anchor3/good.reanchor.json");
    let base = |r: &str| -> Vec<String> {
        [
            "reanchor-artifact",
            r,
            &art,
            "--trust",
            &ml,
            "--trust",
            &slh,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    };
    let go = |mut a: Vec<String>, extra: &[&str]| {
        a.extend(extra.iter().map(|s| s.to_string()));
        run(&a.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let cutoff = fp_raw("anchor3_cutoff_utc");
    let (code, out) = go(
        base(&rec),
        &["--classical-trust", &cl, "--anchored-not-after", &cutoff],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"kind\": \"reanchor-artifact\""));
    assert_eq!(
        go(
            base(&rec),
            &[
                "--classical-trust",
                &cl,
                "--anchored-not-after",
                "2020-01-01T00:00:00Z"
            ]
        )
        .0,
        1
    );
    assert_eq!(
        go(
            base(&fx("anchor3/bad-unpinned-classical.json")),
            &["--classical-trust", &cl]
        )
        .0,
        1
    );
    assert_eq!(
        go(
            base(&fx("anchor3/bad-garbage-classical.json")),
            &["--classical-trust", &cl]
        )
        .0,
        1
    );
    // usage: no classical pin (a --trust value never counts), bad cutoff, bad fingerprint
    assert_eq!(go(base(&rec), &["--trust", &cl]).0, 2);
    assert_eq!(
        go(
            base(&rec),
            &[
                "--classical-trust",
                &cl,
                "--anchored-not-after",
                "2027-01-01"
            ]
        )
        .0,
        2
    );
    assert_eq!(go(base(&rec), &["--classical-trust", "abc"]).0, 2);
    // a format-3 record is not a format-2 anchor
    assert_eq!(
        run(&["anchor", &rec, &art, "--trust", &ml, "--trust", &slh]).0,
        1
    );
}

/// Raw string value from trust.json (not limited to 64 chars).
fn fp_raw(role: &str) -> String {
    let t = std::fs::read_to_string(fx("trust.json")).unwrap();
    let i = t.find(&format!("\"{role}\"")).unwrap();
    let rest = &t[i + role.len() + 2..];
    let start = rest.find('"').unwrap() + 1;
    let end = start + rest[start..].find('"').unwrap();
    rest[start..end].to_string()
}

#[test]
fn require_system_gates_flag() {
    let b = fp("bundle_v15_ml_dsa_65");
    let go = |f: &str, extra: &[&str]| {
        let f = fx(f);
        let mut a = vec!["bundle", f.as_str(), "--trust", b.as_str()];
        a.extend(extra);
        run(&a).0
    };
    let req = "--require-system-gates";
    assert_eq!(go("run-remediate-v15.json", &[]), 0);
    assert_eq!(go("run-remediate-v15.json", &[req]), 0);
    assert_eq!(go("run-remediate-v15-not-applicable.json", &[]), 0);
    assert_eq!(go("run-remediate-v15-not-applicable.json", &[req]), 1);
    assert_eq!(
        go(
            "run-remediate-v15-ship-over-failed.json",
            &["--any-verdict"]
        ),
        1
    );
}
