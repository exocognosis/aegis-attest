//! `aegis-verify`: offline verifier for Aegis attestation bundles and re-anchor records.
//!
//! Exit codes: 0 = verified, 1 = tampered / policy failure / unparseable record, 2 = usage.

use std::path::PathBuf;
use std::process::ExitCode;

use aegis_attest_core::{BundlePolicy, TrustSet, json, verify_anchor, verify_bundle};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    version,
    about = "Verify Aegis PQC attestation bundles and re-anchor records (offline, no network)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct Trust {
    /// Pinned signer fingerprint: hex SHA3-256 of the raw public key (64 chars). Repeatable.
    /// Also read from AEGIS_TRUSTED_KEYS (comma separated).
    #[arg(long = "trust", value_name = "FINGERPRINT")]
    trust: Vec<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify a bundle or an aegis-run.json run record.
    Bundle {
        file: PathBuf,
        #[command(flatten)]
        trust: Trust,
        /// Check authenticity only; do not require the verdict to be SHIP.
        #[arg(long)]
        any_verdict: bool,
        /// Require the signed mutation_gate.kill_rate to be at least RATIO (0.0 to 1.0).
        #[arg(long, value_name = "RATIO")]
        min_mutation_score: Option<f64>,
        /// Accept a format 1.2 bundle whose signed scope was overridden (default: reject it).
        #[arg(long)]
        allow_scope_override: bool,
        /// Pilot verification: require a format 1.2 bundle signed under exactly this scope hash
        /// (SHA3-256 of the canonical scope document, 64 hex chars).
        #[arg(long, value_name = "SCOPE_SHA3")]
        require_scope: Option<String>,
    },
    /// Verify a re-anchor record against the exact evidence bytes.
    Anchor {
        anchor: PathBuf,
        evidence: PathBuf,
        #[command(flatten)]
        trust: Trust,
    },
}

fn usage(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("aegis-verify: {msg}");
    ExitCode::from(2)
}

fn trust_set(t: &Trust) -> Result<TrustSet, String> {
    let mut set = TrustSet::new();
    if let Ok(env) = std::env::var("AEGIS_TRUSTED_KEYS") {
        set.add_list(&env)
            .map_err(|e| format!("AEGIS_TRUSTED_KEYS: {e}"))?;
    }
    for fp in &t.trust {
        set.add(fp).map_err(|e| e.to_string())?;
    }
    if set.is_empty() {
        return Err(
            "no trusted signer pinned: pass --trust <fingerprint> or set AEGIS_TRUSTED_KEYS".into(),
        );
    }
    Ok(set)
}

fn read(p: &PathBuf) -> Result<Vec<u8>, String> {
    std::fs::read(p).map_err(|e| format!("cannot read {}: {e}", p.display()))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let report = match &cli.cmd {
        Cmd::Bundle {
            file,
            trust,
            any_verdict,
            min_mutation_score,
            allow_scope_override,
            require_scope,
        } => {
            if let Some(sc) = require_scope
                && (sc.len() != 64 || !sc.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return usage(format!(
                    "--require-scope must be a 64-hex SHA3-256 scope hash, got {sc:?}"
                ));
            }
            if let Some(m) = min_mutation_score
                && !(0.0..=1.0).contains(m)
            {
                return usage(format!(
                    "--min-mutation-score must be a ratio between 0 and 1, got {m}"
                ));
            }
            let trust = match trust_set(trust) {
                Ok(t) => t,
                Err(e) => return usage(e),
            };
            let bytes = match read(file) {
                Ok(b) => b,
                Err(e) => return usage(e),
            };
            let policy = BundlePolicy {
                any_verdict: *any_verdict,
                min_mutation_score: *min_mutation_score,
                allow_scope_override: *allow_scope_override,
                require_scope: require_scope.as_ref().map(|s| s.to_ascii_lowercase()),
            };
            verify_bundle(&bytes, &trust, &policy)
        }
        Cmd::Anchor {
            anchor,
            evidence,
            trust,
        } => {
            let trust = match trust_set(trust) {
                Ok(t) => t,
                Err(e) => return usage(e),
            };
            let (a, e) = match (read(anchor), read(evidence)) {
                (Ok(a), Ok(e)) => (a, e),
                (Err(e), _) | (_, Err(e)) => return usage(e),
            };
            verify_anchor(&a, &e, &trust)
        }
    };
    println!("{}", json::pretty(&report.to_json()));
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
