//! Pinned signer fingerprints.

use std::collections::BTreeSet;
use std::fmt;

/// A set of pinned signer fingerprints (64 lowercase hex chars each).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustSet(BTreeSet<String>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadFingerprint(pub String);

impl fmt::Display for BadFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid fingerprint {:?}: expected 64 hex characters (SHA3-256 of the raw public key; \
             the 40-character key_id prefix is not accepted)",
            self.0
        )
    }
}
impl std::error::Error for BadFingerprint {}

impl TrustSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add(&mut self, fp: &str) -> Result<(), BadFingerprint> {
        let fp = fp.trim();
        if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BadFingerprint(fp.to_string()));
        }
        self.0.insert(fp.to_ascii_lowercase());
        Ok(())
    }
    /// Parse a comma-separated list (the `AEGIS_TRUSTED_KEYS` format); blanks are skipped.
    pub fn add_list(&mut self, list: &str) -> Result<(), BadFingerprint> {
        list.split(',')
            .filter(|s| !s.trim().is_empty())
            .try_for_each(|s| self.add(s))
    }
    pub fn contains(&self, fp: &str) -> bool {
        self.0.contains(fp)
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}
