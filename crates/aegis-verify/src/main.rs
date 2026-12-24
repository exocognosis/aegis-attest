//! `aegis-verify`: offline verifier for Aegis attestation bundles and re-anchor records.
//!
//! Exit codes: 0 = verified, 1 = tampered / policy failure / unparseable record, 2 = usage.

use std::path::PathBuf;
use std::process::ExitCode;

use aegis_attest_core::anchor3::parse_utc;
use aegis_attest_core::verify::RolloutRequirement;
use aegis_attest_core::{
    BundlePolicy, TrustSet, json, verify_anchor, verify_bundle, verify_reanchor_artifact,
};
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    version,
    about = "Verify Aegis PQC attestation bundles and re-anchor records (offline, no network)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// `--require-rollout` values (reference verifier: staged, cutover, any).
#[derive(Clone, Copy, ValueEnum)]
enum Rollout {
    Staged,
    Cutover,
    Any,
}

impl From<Rollout> for RolloutRequirement {
    fn from(r: Rollout) -> Self {
        match r {
            Rollout::Staged => RolloutRequirement::Staged,
            Rollout::Cutover => RolloutRequirement::Cutover,
            Rollout::Any => RolloutRequirement::Any,
        }
    }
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
        /// Require the signed mutation score, killed / (total_mutants - equivalent), to be at
        /// least RATIO (0.0 to 1.0).
        #[arg(long, value_name = "RATIO")]
        min_mutation_score: Option<f64>,
        /// Require at least N judged mutants (total_mutants - equivalent) in the signed gate.
        #[arg(long, value_name = "N")]
        min_mutants: Option<u64>,
        /// Allow at most N human-marked equivalent mutants in the signed gate.
        #[arg(long, value_name = "N")]
        max_equivalent: Option<u64>,
        /// Require the signed subject.base.git_commit to start with SHA (7 to 64 hex chars).
        #[arg(long, value_name = "SHA")]
        base_commit: Option<String>,
        /// Accept a format 1.2 or later bundle whose signed scope was overridden (default: reject it).
        #[arg(long)]
        allow_scope_override: bool,
        /// Pilot verification: require a format 1.2 or later bundle signed under exactly this scope hash
        /// (SHA3-256 of the canonical scope document, 64 hex chars).
        #[arg(long, value_name = "SCOPE_SHA3")]
        require_scope: Option<String>,
        /// Require a format 1.3+ bundle whose signed rollout.strategy is staged, cutover, or either
        /// (any). A bundle older than 1.3 fails only this check.
        #[arg(long, value_name = "STRATEGY", value_enum)]
        require_rollout: Option<Rollout>,
        /// Accept a format 1.4 or 1.5 bundle that signs up to N tests which already failed before
        /// the patch (default 0: a bundle that lists any fails unless you opt in).
        #[arg(long, value_name = "N")]
        max_baseline_failures: Option<u64>,
        /// Require a format 1.5 bundle in which every system gate passed. Older bundles and gates
        /// marked not_applicable fail.
        #[arg(long)]
        require_system_gates: bool,
    },
    /// Verify a re-anchor record against the exact evidence bytes.
    Anchor {
        anchor: PathBuf,
        evidence: PathBuf,
        #[command(flatten)]
        trust: Trust,
    },
    /// Verify an artifact re-anchor record (anchor format 3) against the exact artifact bytes.
    ReanchorArtifact {
        record: PathBuf,
        artifact: PathBuf,
        /// ML-DSA-65 and SLH-DSA fingerprints (or AEGIS_TRUSTED_KEYS).
        #[command(flatten)]
        trust: Trust,
        /// Pinned Ed25519 fingerprint, hex SHA3-256 of the raw 32-byte key. Repeatable.
        /// Also read from AEGIS_CLASSICAL_TRUSTED_KEYS. A --trust value never counts here.
        #[arg(long = "classical-trust", value_name = "FINGERPRINT")]
        classical_trust: Vec<String>,
        /// Reject a record whose anchored_at_utc is later than this RFC 3339 instant
        /// (offset required, e.g. 2027-01-01T00:00:00Z).
        #[arg(long, value_name = "RFC3339")]
        anchored_not_after: Option<String>,
    },
}

fn usage(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("aegis-verify: {msg}");
    ExitCode::from(2)
}

fn trust_set(t: &Trust) -> Result<TrustSet, String> {
    pins(&t.trust, "AEGIS_TRUSTED_KEYS", "--trust", "trusted signer")
}

fn pins(args: &[String], env: &str, flag: &str, what: &str) -> Result<TrustSet, String> {
    let mut set = TrustSet::new();
    if let Ok(v) = std::env::var(env) {
        set.add_list(&v).map_err(|e| format!("{env}: {e}"))?;
    }
    for fp in args {
        set.add(fp).map_err(|e| e.to_string())?;
    }
    if set.is_empty() {
        return Err(format!(
            "no {what} pinned: pass {flag} <fingerprint> or set {env}"
        ));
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
            min_mutants,
            max_equivalent,
            base_commit,
            allow_scope_override,
            require_scope,
            require_rollout,
            max_baseline_failures,
            require_system_gates,
        } => {
            if let Some(sha) = base_commit
                && (!(7..=64).contains(&sha.len()) || !sha.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return usage(format!(
                    "--base-commit must be 7 to 64 hex characters, got {sha:?}"
                ));
            }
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
                min_mutants: *min_mutants,
                max_equivalent: *max_equivalent,
                base_commit: base_commit.as_ref().map(|s| s.to_ascii_lowercase()),
                require_rollout: require_rollout.map(RolloutRequirement::from),
                max_baseline_failures: *max_baseline_failures,
                require_system_gates: *require_system_gates,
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
        Cmd::ReanchorArtifact {
            record,
            artifact,
            trust,
            classical_trust,
            anchored_not_after,
        } => {
            let cutoff = match anchored_not_after.as_deref().map(|s| (s, parse_utc(s))) {
                None => None,
                Some((_, Some(t))) => Some(t),
                Some((s, None)) => {
                    return usage(format!(
                        "--anchored-not-after must be an RFC 3339 time with an offset, got {s:?}"
                    ));
                }
            };
            let trust = match trust_set(trust) {
                Ok(t) => t,
                Err(e) => return usage(e),
            };
            let classical = match pins(
                classical_trust,
                "AEGIS_CLASSICAL_TRUSTED_KEYS",
                "--classical-trust",
                "classical key",
            ) {
                Ok(t) => t,
                Err(e) => return usage(e),
            };
            let (r, a) = match (read(record), read(artifact)) {
                (Ok(r), Ok(a)) => (r, a),
                (Err(e), _) | (_, Err(e)) => return usage(e),
            };
            verify_reanchor_artifact(&r, &a, &trust, &classical, cutoff)
        }
    };
    println!("{}", json::pretty(&report.to_json()));
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
