//! Reference verifier for the Aegis PQC attestation format.
//!
//! - Bundle format 1.0: RFC 6962 Merkle tree (SHA3-256) over canonical-JSON evidence
//!   leaves, ML-DSA-65 (FIPS 204) signature over the whole canonical bundle body.
//! - Re-anchor format 2: evidence hash countersigned with ML-DSA-65 and
//!   SLH-DSA-SHA2-128f (FIPS 205).
//! - Artifact re-anchor format 3: an Ed25519-signed artifact (re-checked here) countersigned
//!   with ML-DSA-65 and SLH-DSA-SHA2-128f, with separate classical pins.
//!
//! Every signer must be pinned by fingerprint (SHA3-256 of the raw public key);
//! a key embedded in a record is never trusted on its own. No I/O, no network.
//!
//! ```no_run
//! use aegis_attest_core::{trust::TrustSet, verify::{verify_bundle, BundlePolicy}};
//! let mut trust = TrustSet::new();
//! trust.add("8f6e1a9b4acf2d2fc1ab2bf9069d011cc3aa97de621a56ae0cea36209b0d35d9").unwrap();
//! let report = verify_bundle(&std::fs::read("aegis-run.json").unwrap(), &trust, &BundlePolicy::default());
//! assert!(report.ok);
//! ```

pub mod anchor3;
pub mod crypto;
pub mod json;
pub mod merkle;
pub mod system_gates;
pub mod trust;
pub mod verify;

pub use anchor3::verify_reanchor_artifact;
pub use trust::TrustSet;
pub use verify::{BundlePolicy, Report, verify_anchor, verify_bundle};
