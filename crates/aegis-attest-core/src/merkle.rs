//! RFC 6962 Merkle Tree Hash with H = SHA3-256.

use sha3::{Digest, Sha3_256};

pub type Hash = [u8; 32];

pub fn sha3(data: &[u8]) -> Hash {
    Sha3_256::digest(data).into()
}

pub fn sha3_hex(data: &[u8]) -> String {
    hex::encode(sha3(data))
}

/// MTH(D[n]) per RFC 6962 section 2.1: empty tree = H(""), leaf = H(0x00 || d),
/// node = H(0x01 || MTH(D[0:k]) || MTH(D[k:n])) with k the largest power of two < n.
pub fn root<T: AsRef<[u8]>>(leaves: &[T]) -> Hash {
    match leaves.len() {
        0 => sha3(b""),
        1 => {
            let mut h = Sha3_256::new();
            h.update([0x00]);
            h.update(leaves[0].as_ref());
            h.finalize().into()
        }
        n => {
            let k = split(n);
            let mut h = Sha3_256::new();
            h.update([0x01]);
            h.update(root(&leaves[..k]));
            h.update(root(&leaves[k..]));
            h.finalize().into()
        }
    }
}

fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_and_node_are_domain_separated() {
        let (a, b) = (b"a".to_vec(), b"b".to_vec());
        let two = root(&[a.clone(), b.clone()]);
        // A forged single leaf whose bytes equal the concatenated child hashes must not collide.
        let mut forged = Vec::new();
        forged.extend_from_slice(&root(&[a]));
        forged.extend_from_slice(&root(&[b]));
        assert_ne!(two, root(&[forged]));
    }

    #[test]
    fn split_points() {
        assert_eq!([2, 3, 4, 5, 8, 9].map(split), [1, 2, 2, 4, 4, 8]);
    }
}
