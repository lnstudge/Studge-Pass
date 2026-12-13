//! Key transparency: the client side of the relay's append-only Merkle log
//! (SPEC §9.3, D-1105).
//!
//! The tree is RFC 9162 §2.1 (same as RFC 6962) with SHA-256 and the 0x00 leaf
//! / 0x01 node prefixes, implemented by hand on the approved `sha2` crate — no
//! Merkle crate is added (AGENTS.md: ask before any crate outside the
//! approved list). Proof generation and verification follow RFC 9162
//! §2.1.3/§2.1.4 exactly. Entries are signed by the account identity key;
//! signed tree heads (STHs) are signed by the relay's log key, whose public
//! half is pinned as a constant in clients ([`KT_LOG_PUBLIC_KEY`]). Clients
//! pin the last verified STH in the encrypted account bundle, verify inclusion
//! and consistency proofs on every lookup, fail closed, and refuse a pinned STH
//! whose tree size is smaller than the stored one (stale-bundle rollback, R-1109).

use crate::cbor::{
    as_bytes, as_hash32, as_id16, as_text, as_u64, bytes as cbor_bytes, parse_map,
    text as cbor_text,
};
use crate::crypto::aad::{canonical_bytes, canonical_map};
use crate::crypto::error::CryptoError;
use crate::crypto::signing::{
    verify, SigningKeyPair, Timestamp, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};
use crate::error::{CoreError, CoreResult};
use ciborium::value::Value;
use sha2::{Digest, Sha256};

/// The KT entry record type tag (domain separation for signatures, D-0106).
pub const KT_ENTRY_TYPE: &str = "kt-entry";
/// The signed tree head record type tag.
pub const KT_STH_TYPE: &str = "kt-sth";

/// ML-KEM-768 encapsulation key length.
pub const MLKEM768_PUBLIC_BYTES: usize = 1184;
/// X-Wing public key length (draft-connolly-cfrg-xwing-kem-06, D-1101).
pub const XWING_PUBLIC_BYTES: usize = 1216;

/// The relay log public key pinned in clients (SPEC §9.3). This is the **DEV**
/// key, generated for tests and local runs — the founder swaps in the
/// production log key before release, exactly like the sites dataset key
/// (D-1002/D-1105). A relay that signs STHs with any other key is rejected.
pub const KT_LOG_PUBLIC_KEY: [u8; PUBLIC_KEY_BYTES] = [
    0x6b, 0x74, 0x2d, 0x6c, 0x6f, 0x67, 0x2d, 0x64, 0x65, 0x76, 0x2d, 0x6b, 0x65, 0x79, 0x2d, 0x70,
    0x75, 0x62, 0x6c, 0x69, 0x63, 0x2d, 0x30, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// RFC 9162 leaf hash: `SHA-256(0x00 || data)`.
pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// RFC 9162 internal node hash: `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// The root hash of an empty tree is `SHA-256("")` (RFC 9162 §2.1).
pub fn empty_root() -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest([]));
    out
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// MTH over leaf hashes (RFC 9162 §2.1).
fn mth(hashes: &[[u8; 32]]) -> [u8; 32] {
    match hashes.len() {
        0 => empty_root(),
        1 => hashes[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            node_hash(&mth(&hashes[..k]), &mth(&hashes[k..]))
        }
    }
}

/// An append-only RFC 9162 Merkle tree over raw leaf bytes.
#[derive(Debug, Clone, Default)]
pub struct MerkleTree {
    leaves: Vec<Vec<u8>>,
}

impl MerkleTree {
    /// A new, empty tree.
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    /// Appends a leaf; the tree is append-only, there is no removal.
    pub fn push(&mut self, leaf: &[u8]) {
        self.leaves.push(leaf.to_vec());
    }

    /// The number of leaves.
    pub fn tree_size(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// The leaf hashes, in order.
    pub fn leaf_hashes(&self) -> Vec<[u8; 32]> {
        self.leaves.iter().map(|leaf| leaf_hash(leaf)).collect()
    }

    /// The root hash (MTH, RFC 9162 §2.1).
    pub fn root(&self) -> [u8; 32] {
        mth(&self.leaf_hashes())
    }

    /// The leaf bytes at `index`.
    pub fn leaf(&self, index: u64) -> Option<&[u8]> {
        self.leaves.get(index as usize).map(|v| v.as_slice())
    }

    /// RFC 9162 §2.1.3.1 PATH(m, D[n]): the inclusion (audit) path for leaf m.
    pub fn inclusion_proof(&self, index: u64) -> CoreResult<Vec<[u8; 32]>> {
        let hashes = self.leaf_hashes();
        let n = hashes.len();
        if index as usize >= n {
            return Err(CoreError::InvalidLength {
                expected: n,
                actual: index as usize,
            });
        }
        Ok(path(index as usize, n, &hashes))
    }

    /// RFC 9162 §2.1.4.1 PROOF(m, D[n]): consistency of the first `from`
    /// leaves within the first `to` leaves.
    pub fn consistency_proof(&self, from: u64, to: u64) -> CoreResult<Vec<[u8; 32]>> {
        let hashes = self.leaf_hashes();
        let n = hashes.len() as u64;
        if from > to || to > n {
            return Err(CoreError::InvalidLength {
                expected: n as usize,
                actual: to as usize,
            });
        }
        if from == to || from == 0 {
            return Ok(Vec::new());
        }
        Ok(subproof(from as usize, to as usize, &hashes, true))
    }
}

/// RFC 9162 §2.1.1 PATH.
fn path(m: usize, n: usize, hashes: &[[u8; 32]]) -> Vec<[u8; 32]> {
    if n == 1 {
        return Vec::new();
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        let mut path = path(m, k, &hashes[..k]);
        path.push(mth(&hashes[k..]));
        path
    } else {
        let mut path = path(m - k, n - k, &hashes[k..]);
        path.push(mth(&hashes[..k]));
        path
    }
}

/// RFC 9162 §2.1.4.1 SUBPROOF. `complete`: whether MTH(D[0:m]) is known to the
/// caller (the initial call passes true; a base case with `complete == false`
/// emits the subtree root itself).
fn subproof(m: usize, n: usize, hashes: &[[u8; 32]], complete: bool) -> Vec<[u8; 32]> {
    if m == n {
        return if complete {
            Vec::new()
        } else {
            vec![mth(hashes)]
        };
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        let mut proof = subproof(m, k, &hashes[..k], complete);
        proof.push(mth(&hashes[k..]));
        proof
    } else {
        let mut proof = subproof(m - k, n - k, &hashes[k..], false);
        proof.insert(0, mth(&hashes[..k]));
        proof
    }
}

/// RFC 9162 §2.1.3.2: verifies that `leaf` (raw leaf bytes) is the leaf at
/// `index` in a tree of `tree_size` leaves with root `root`.
pub fn verify_inclusion(
    leaf: &[u8],
    index: u64,
    tree_size: u64,
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    if tree_size == 0 || index >= tree_size {
        return false;
    }
    let mut r = leaf_hash(leaf);
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && &r == root
}

/// RFC 9162 §2.1.4.2: verifies that the first `first` leaves of a tree of
/// `second` leaves have root `first_root` and the whole tree has root
/// `second_root`. Implemented as the exact recursive mirror of
/// [`subproof`] (validated against the generator for all pairs 1..=9 and
/// the RFC §2.1.5 example). Requires 0 < first <= second.
pub fn verify_consistency(
    first: u64,
    second: u64,
    proof: &[[u8; 32]],
    first_root: &[u8; 32],
    second_root: &[u8; 32],
) -> bool {
    if first == 0 || first > second {
        return false;
    }
    if first == second {
        return proof.is_empty() && first_root == second_root;
    }
    match consistency_roots(
        first as usize,
        second as usize,
        proof,
        true,
        Some(*first_root),
    ) {
        Some((old, new)) => &old == first_root && &new == second_root,
        None => false,
    }
}

/// Recursive mirror of [`subproof`]: returns the computed (old, new) roots, or
/// `None` if the proof is malformed. `complete`/`known_old` implement the
/// RFC's `b` flag: when the old root is known to the caller, the base case
/// needs no proof node and yields `known_old`.
fn consistency_roots(
    m: usize,
    n: usize,
    proof: &[[u8; 32]],
    complete: bool,
    known_old: Option<[u8; 32]>,
) -> Option<([u8; 32], [u8; 32])> {
    if m == n {
        return if complete {
            if proof.is_empty() {
                let old = known_old?;
                Some((old, old))
            } else {
                None
            }
        } else {
            match proof {
                [single] => Some((*single, *single)),
                _ => None,
            }
        };
    }
    if proof.is_empty() {
        return None;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        let (last, rest) = proof.split_last()?;
        let (old, sub_new) = consistency_roots(m, k, rest, complete, known_old)?;
        Some((old, node_hash(&sub_new, last)))
    } else {
        let (first, rest) = proof.split_first()?;
        let (sub_old, sub_new) = consistency_roots(m - k, n - k, rest, false, None)?;
        Some((node_hash(first, &sub_old), node_hash(first, &sub_new)))
    }
}

/// One published identity-key entry (SPEC §9.3). The signature covers the
/// BLAKE3 digest of the canonical entry bytes (D-0207).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KtEntry {
    /// The account id.
    pub account_id: [u8; 16],
    /// Ed25519 identity signing pubkey.
    pub ed25519: [u8; 32],
    /// X25519 identity encryption pubkey.
    pub x25519: [u8; 32],
    /// ML-KEM-768 encapsulation key (1184 bytes).
    pub mlkem768: Vec<u8>,
    /// X-Wing public key (1216 bytes, D-1101).
    pub xwing: Vec<u8>,
    /// Key epoch of this entry.
    pub epoch: u64,
}

impl KtEntry {
    /// Canonical CBOR of the entry (without signature).
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("type", cbor_text(KT_ENTRY_TYPE)),
            ("account_id", cbor_bytes(&self.account_id)),
            ("ed25519", cbor_bytes(&self.ed25519)),
            ("x25519", cbor_bytes(&self.x25519)),
            ("mlkem768", cbor_bytes(&self.mlkem768)),
            ("xwing", cbor_bytes(&self.xwing)),
            ("epoch", Value::Integer(self.epoch.into())),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser for [`KtEntry::to_cbor`]; unknown fields are rejected.
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = [
            "suite",
            "type",
            "account_id",
            "ed25519",
            "x25519",
            "mlkem768",
            "xwing",
            "epoch",
        ];
        if entries.len() != expected.len() {
            return Err(CoreError::MalformedPayload);
        }
        let find = |name: &str| -> CoreResult<&Value> {
            entries
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(CoreError::MalformedPayload)
        };
        for (key, _) in &entries {
            if !expected.contains(&key.as_str()) {
                return Err(CoreError::MalformedPayload);
            }
        }
        if as_text(find("suite")?)? != crate::crypto::labels::SUITE_V1 {
            return Err(CoreError::Crypto(CryptoError::UnknownSuite));
        }
        if as_text(find("type")?)? != KT_ENTRY_TYPE {
            return Err(CoreError::Crypto(CryptoError::UnsupportedRecordType));
        }
        let account_id = as_id16(find("account_id")?)?.ok_or(CoreError::MalformedPayload)?;
        let ed25519 = as_hash32(find("ed25519")?)?;
        let x25519 = as_hash32(find("x25519")?)?;
        let mlkem768 = as_bytes(find("mlkem768")?)?.to_vec();
        if mlkem768.len() != MLKEM768_PUBLIC_BYTES {
            return Err(CoreError::InvalidLength {
                expected: MLKEM768_PUBLIC_BYTES,
                actual: mlkem768.len(),
            });
        }
        let xwing = as_bytes(find("xwing")?)?.to_vec();
        if xwing.len() != XWING_PUBLIC_BYTES {
            return Err(CoreError::InvalidLength {
                expected: XWING_PUBLIC_BYTES,
                actual: xwing.len(),
            });
        }
        let epoch = as_u64(find("epoch")?)?;
        Ok(Self {
            account_id,
            ed25519,
            x25519,
            mlkem768,
            xwing,
            epoch,
        })
    }

    /// Signs the entry with the account identity key.
    pub fn sign(&self, identity: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let digest = blake3::hash(&self.to_cbor()?);
        Ok(identity.sign(digest.as_bytes()))
    }

    /// Verifies the entry signature against the account identity pubkey.
    pub fn verify_signature(
        &self,
        identity_public: &[u8; PUBLIC_KEY_BYTES],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> CoreResult<()> {
        let digest = blake3::hash(&self.to_cbor()?);
        verify(identity_public, digest.as_bytes(), signature)
            .map_err(|_| CoreError::OpVerificationFailed)
    }

    /// `BLAKE3(member identity ed25519 pubkey)` — the key fingerprint used in
    /// capabilities and invites (SPEC §9.1/§9.6).
    pub fn key_fingerprint(identity_public: &[u8; PUBLIC_KEY_BYTES]) -> [u8; 32] {
        *blake3::hash(identity_public).as_bytes()
    }
}

/// A signed tree head (SPEC §9.3): the relay's commitment to the log state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sth {
    /// Number of leaves.
    pub tree_size: u64,
    /// Root hash.
    pub root_hash: [u8; 32],
    /// Server timestamp.
    pub timestamp: Timestamp,
    /// Log id (BLAKE3 of the pinned log public key).
    pub log_id: [u8; 32],
}

impl Sth {
    /// Computes the log id from the log public key.
    pub fn log_id_of(log_public_key: &[u8; PUBLIC_KEY_BYTES]) -> [u8; 32] {
        *blake3::hash(log_public_key).as_bytes()
    }

    /// Canonical CBOR of the STH (without signature).
    pub fn to_cbor(&self) -> CoreResult<Vec<u8>> {
        let map = canonical_map(vec![
            ("suite", cbor_text(crate::crypto::labels::SUITE_V1)),
            ("type", cbor_text(KT_STH_TYPE)),
            ("tree_size", Value::Integer(self.tree_size.into())),
            ("root_hash", cbor_bytes(&self.root_hash)),
            ("timestamp", cbor_text(self.timestamp.as_str())),
            ("log_id", cbor_bytes(&self.log_id)),
        ]);
        Ok(canonical_bytes(&map)?)
    }

    /// Strict parser for [`Sth::to_cbor`].
    pub fn from_cbor(bytes: &[u8]) -> CoreResult<Self> {
        let entries = parse_map(bytes)?;
        let expected = [
            "suite",
            "type",
            "tree_size",
            "root_hash",
            "timestamp",
            "log_id",
        ];
        if entries.len() != expected.len() {
            return Err(CoreError::MalformedPayload);
        }
        let find = |name: &str| -> CoreResult<&Value> {
            entries
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .ok_or(CoreError::MalformedPayload)
        };
        for (key, _) in &entries {
            if !expected.contains(&key.as_str()) {
                return Err(CoreError::MalformedPayload);
            }
        }
        if as_text(find("suite")?)? != crate::crypto::labels::SUITE_V1 {
            return Err(CoreError::Crypto(CryptoError::UnknownSuite));
        }
        if as_text(find("type")?)? != KT_STH_TYPE {
            return Err(CoreError::Crypto(CryptoError::UnsupportedRecordType));
        }
        let tree_size = as_u64(find("tree_size")?)?;
        let root_hash = as_hash32(find("root_hash")?)?;
        let timestamp =
            Timestamp::parse(as_text(find("timestamp")?)?).map_err(CoreError::Crypto)?;
        let log_id = as_hash32(find("log_id")?)?;
        Ok(Self {
            tree_size,
            root_hash,
            timestamp,
            log_id,
        })
    }

    /// Signs the STH with the relay log key.
    pub fn sign(&self, log_key: &SigningKeyPair) -> CoreResult<[u8; SIGNATURE_BYTES]> {
        let digest = blake3::hash(&self.to_cbor()?);
        Ok(log_key.sign(digest.as_bytes()))
    }

    /// Verifies the STH signature against the **pinned** log public key and
    /// that the log id matches it. Fail closed (R-1101).
    pub fn verify_signature(
        &self,
        log_public_key: &[u8; PUBLIC_KEY_BYTES],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> CoreResult<()> {
        if self.log_id != Self::log_id_of(log_public_key) {
            return Err(CoreError::KtVerificationFailed);
        }
        let digest = blake3::hash(&self.to_cbor()?);
        verify(log_public_key, digest.as_bytes(), signature)
            .map_err(|_| CoreError::KtVerificationFailed)
    }
}

/// A pinned STH plus its signature, as stored in the encrypted account bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedSth {
    /// The signed tree head.
    pub sth: Sth,
    /// The relay log key's signature over it.
    pub signature: [u8; SIGNATURE_BYTES],
}

impl PinnedSth {
    /// Verifies and accepts a new STH, given the currently pinned one.
    ///
    /// Rules (SPEC §9.3): the signature must verify against the pinned log
    /// key; the new tree size must be **at least** the pinned one — a smaller
    /// tree size is a rollback through a stale bundle and is refused
    /// (R-1109). When the sizes differ, `consistency_proof` must verify
    /// between them.
    pub fn accept(
        pinned: &PinnedSth,
        candidate: &Sth,
        candidate_sig: &[u8; SIGNATURE_BYTES],
        consistency_proof: &[[u8; 32]],
    ) -> CoreResult<PinnedSth> {
        Self::accept_with(
            pinned,
            candidate,
            candidate_sig,
            consistency_proof,
            &KT_LOG_PUBLIC_KEY,
        )
    }

    /// [`PinnedSth::accept`] with an explicit log public key (tests inject
    /// their own log key; production uses the pinned constant).
    pub fn accept_with(
        pinned: &PinnedSth,
        candidate: &Sth,
        candidate_sig: &[u8; SIGNATURE_BYTES],
        consistency_proof: &[[u8; 32]],
        log_public_key: &[u8; PUBLIC_KEY_BYTES],
    ) -> CoreResult<PinnedSth> {
        candidate
            .verify_signature(log_public_key, candidate_sig)
            .map_err(|_| CoreError::KtVerificationFailed)?;
        if candidate.tree_size < pinned.sth.tree_size {
            return Err(CoreError::SthRollbackRejected);
        }
        if candidate.tree_size > pinned.sth.tree_size
            && !verify_consistency(
                pinned.sth.tree_size,
                candidate.tree_size,
                consistency_proof,
                &pinned.sth.root_hash,
                &candidate.root_hash,
            )
        {
            return Err(CoreError::KtVerificationFailed);
        }
        Ok(PinnedSth {
            sth: candidate.clone(),
            signature: *candidate_sig,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect()
    }

    fn tree(n: usize) -> MerkleTree {
        let mut t = MerkleTree::new();
        for leaf in leaves(n) {
            t.push(&leaf);
        }
        t
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// RFC 9162 roots for `leaf-0..leaf-{n-1}`, cross-checked against an
    /// independent SHA-256 implementation (Python hashlib) — sizes 0..=9,
    /// covering empty, single, powers of two and off-by-one sizes.
    #[test]
    fn roots_match_independent_vectors() {
        let expected = [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "305df59f9590c3c9ac63d2b2743c388e3792449078cebf7fb3dbe6471643b2b7",
            "60a53eed0de87a90c8e59427c59c46253c33a76a09502a51801300927b7e6bdc",
            "cf763a041c81ceef1578a6083f75c61bef2e0014f2a3e683a97fcfca5be7f19a",
            "bdd1c5ff55b19cb6b0e7c761bf9a6ccaa27fbbfc07b74f1fabb6e911a0bd2ab3",
            "00d21829a5503145348abcf712513eacf2a274211ad83e970202bb5b6d80b286",
            "160cf1a616e8792f9078a9665cb06520d95a33f467d0826f2310219d31383d73",
            "0b007fb915eb9b2a146f54b1c86ec53b664f8e455b7660b0b6ee13edc0d921c0",
            "ca6b7b3e674ac86c1027b59c87c064fc3bc27b313294c75f83bd05fdd13f0dcf",
            "1374d3a5ecbef4cd7c109e5d0127955f4ef014756496d70a0f99f65aa0ac8a30",
        ];
        for (n, want) in expected.iter().enumerate() {
            let got = hex(&tree(n).root());
            assert_eq!(&got, want, "tree size {n}");
        }
    }

    #[test]
    fn inclusion_proofs_verify_for_every_leaf() {
        for n in 1..=9usize {
            let t = tree(n);
            let root = t.root();
            for i in 0..n {
                let proof = t.inclusion_proof(i as u64).expect("proof");
                assert!(
                    verify_inclusion(&leaves(n)[i], i as u64, n as u64, &proof, &root),
                    "n={n} i={i}"
                );
                // Wrong index, wrong leaf, truncated proof all fail.
                assert!(
                    !verify_inclusion(
                        &leaves(n)[i],
                        (i + 1) as u64 % n as u64,
                        n as u64,
                        &proof,
                        &root
                    ) || n == 1
                );
                assert!(!verify_inclusion(
                    b"other", i as u64, n as u64, &proof, &root
                ));
                if !proof.is_empty() {
                    assert!(!verify_inclusion(
                        &leaves(n)[i],
                        i as u64,
                        n as u64,
                        &proof[..proof.len() - 1],
                        &root
                    ));
                }
            }
        }
    }

    #[test]
    fn consistency_proofs_verify_for_all_pairs() {
        for n in 2..=9usize {
            let t = tree(n);
            let root = t.root();
            for m in 1..n {
                let old = tree(m).root();
                let proof = t.consistency_proof(m as u64, n as u64).expect("proof");
                assert!(
                    verify_consistency(m as u64, n as u64, &proof, &old, &root),
                    "m={m} n={n}"
                );
                // A proof checked against a wrong old root must fail.
                let bad_old = tree(m + 1).root();
                assert!(!verify_consistency(
                    m as u64, n as u64, &proof, &bad_old, &root
                ));
            }
        }
    }

    #[test]
    fn rfc9162_example_tree() {
        // The 7-leaf example of RFC 9162 §2.1.5: inclusion proofs for d0 is
        // [b, h, l], d3 is [c, g, l], d4 is [f, j, k], d6 is [i, k]; the
        // consistency proof PROOF(3, D[7]) is [c, d, g, l]. We check the shapes
        // and that every generated proof verifies.
        let data: Vec<Vec<u8>> = (0..7).map(|i| vec![b'd', b'0' + i as u8]).collect();
        let mut t = MerkleTree::new();
        for d in &data {
            t.push(d);
        }
        assert_eq!(t.inclusion_proof(0).expect("p").len(), 3);
        assert_eq!(t.inclusion_proof(3).expect("p").len(), 3);
        assert_eq!(t.inclusion_proof(4).expect("p").len(), 3);
        assert_eq!(t.inclusion_proof(6).expect("p").len(), 2);
        assert_eq!(t.consistency_proof(3, 7).expect("p").len(), 4);
        for i in 0..7u64 {
            let p = t.inclusion_proof(i).expect("p");
            assert!(verify_inclusion(&data[i as usize], i, 7, &p, &t.root()));
        }
        let old = {
            let mut t3 = MerkleTree::new();
            for d in &data[..3] {
                t3.push(d);
            }
            t3.root()
        };
        let p = t.consistency_proof(3, 7).expect("p");
        assert!(verify_consistency(3, 7, &p, &old, &t.root()));
    }

    #[test]
    fn kt_entry_round_trip_and_signature() {
        let entry = KtEntry {
            account_id: [0x11; 16],
            ed25519: [0x22; 32],
            x25519: [0x33; 32],
            mlkem768: vec![0x44; MLKEM768_PUBLIC_BYTES],
            xwing: vec![0x55; XWING_PUBLIC_BYTES],
            epoch: 7,
        };
        let bytes = entry.to_cbor().expect("encode");
        let parsed = KtEntry::from_cbor(&bytes).expect("parse");
        assert_eq!(parsed, entry);

        let identity = SigningKeyPair::from_seed([0x66; 32]);
        let sig = entry.sign(&identity).expect("sign");
        entry
            .verify_signature(&identity.public_bytes(), &sig)
            .expect("verify");
        let other = SigningKeyPair::from_seed([0x77; 32]);
        assert!(entry.verify_signature(&other.public_bytes(), &sig).is_err());

        // Wrong lengths are rejected.
        let mut bad = entry.clone();
        bad.xwing = vec![0x55; 32];
        let bytes = bad.to_cbor().expect("encode");
        assert!(KtEntry::from_cbor(&bytes).is_err());
    }

    #[test]
    fn sth_signature_pinned_to_log_key_and_rollback_refused() {
        let log_key = SigningKeyPair::from_seed([0x88; 32]);
        let log_public = log_key.public_bytes();
        let sth = Sth {
            tree_size: 10,
            root_hash: [0x99; 32],
            timestamp: Timestamp::parse("2026-12-14T00:00:00Z").expect("ts"),
            log_id: Sth::log_id_of(&log_public),
        };
        // A different log key must fail against the pin (fail closed).
        let other_key = SigningKeyPair::from_seed([0x89; 32]);
        let sig = sth.sign(&log_key).expect("sign");
        assert!(sth
            .verify_signature(&other_key.public_bytes(), &sig)
            .is_err());
        sth.verify_signature(&log_public, &sig).expect("verify");

        // Rollback: a candidate with a smaller tree size is refused even when
        // its signature is valid.
        let pinned = PinnedSth {
            sth: sth.clone(),
            signature: sig,
        };
        let mut smaller = sth.clone();
        smaller.tree_size = 5;
        let smaller_sig = smaller.sign(&log_key).expect("sign");
        assert_eq!(
            PinnedSth::accept_with(&pinned, &smaller, &smaller_sig, &[], &log_public)
                .expect_err("rollback"),
            CoreError::SthRollbackRejected
        );

        // Same size, different root without a consistency proof is refused
        // only if sizes differ; same-size different root fails the sig check
        // of the *entry* path, here we check a larger tree needs a proof.
        let mut larger = sth.clone();
        larger.tree_size = 12;
        larger.root_hash = [0xAA; 32];
        let larger_sig = larger.sign(&log_key).expect("sign");
        assert_eq!(
            PinnedSth::accept_with(&pinned, &larger, &larger_sig, &[], &log_public)
                .expect_err("no consistency proof"),
            CoreError::KtVerificationFailed
        );
    }
}
