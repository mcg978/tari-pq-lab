//! Exp13 — Seed-derived PQ keys: ML-DSA-65 inside the CipherSeed model (H6).
//!
//! Audit hole #6: Falcon sk cannot be derived from any 32-byte seed (the signing
//! procedure keeps expanded state), so adding PQ keys to a wallet would break the
//! "one mnemonic backs everything" model — users WILL mishandle a second secret
//! file. ML-DSA is seed-native: FIPS 204 defines ML-DSA.KeyGen_internal(ξ) — a
//! deterministic expansion of a 32-byte seed to the full keypair (verified in
//! ml-dsa 0.1.2: `SigningKey::from_seed` / `KeyExport::to_bytes -> Seed`).
//!
//! This module proves the derivation discipline we'd apply in CipherSeed:
//!   pq_sk = ML-DSA.KeyGen_internal( KDF(cipher_seed_entropy, branch="pq_seed_v1", index) )
//!   - domain-separated argon2/Blake branch (mirrors cipher_seed.rs argon2_salt pattern)
//!   - per-index derivation: one ML-DSA key per key_id index, like ECC branches
//!   - deterministic: same (entropy, index) => same keypair across wallets/restores
//!   - zeroization: intermediate material dropped
//!
//! Falcon remains node/registry-side (sk is a file, never mnemonic-derived).

use crate::pq::scheme::PqScheme;
use blake2::{Blake2b, digest::consts::U32, Digest};
use ml_dsa::{MlDsa65, SigningKey, KeyInit, KeyExport};
use ml_dsa::signature::Keypair as _;
use tari_crypto::hashing::DomainSeparatedHasher;
use zeroize::Zeroize;

// D4 (audit port-duty): Tari's domain-separated hasher — the SAME primitive the
// fork's CipherSeed branch uses (argon2 wraps THIS domain hash as salt; see
// cipher_seed.rs::derive_keys). Fork TODO: argon2id (OWASP params) over this
// domain-hash before feeding ML-DSA's seed.
tari_crypto::hash_domain!(PqSeedDomain, "com.tari.pq.seed.v1", 1);

pub const PQ_SEED_BRANCH: &[u8] = b"tari.pq.seed.v1\0\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqSeedError;

/// Derive the 32-byte ML-DSA seed for `index` from CipherSeed entropy.
/// Fork form: CipherSeed::entropy -> argon2(domain, salt=salt_field) -> branch hash.
/// Lab form mirrors the *discipline* with Blake2b-256 over (entropy, branch, index).
pub fn derive_pq_seed(entropy: &[u8; 32], index: u64) -> [u8; 32] {
    let h = DomainSeparatedHasher::<Blake2b<U32>, PqSeedDomain>::new_with_label("pq_seed")
        .chain(entropy)
        .chain(&index.to_le_bytes())
        .finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(h.as_ref());
    out
}

/// Full derivation: entropy+index -> ML-DSA65 signing key (deterministic).
pub fn derive_mldsa_signing_key(entropy: &[u8; 32], index: u64) -> SigningKey<MlDsa65> {
    let mut seed = derive_pq_seed(entropy, index);
    let sk = SigningKey::<MlDsa65>::new(&mldsa_seed_from_bytes(&seed));
    seed.zeroize();
    sk
}

fn mldsa_seed_from_bytes(b: &[u8; 32]) -> ml_dsa::Seed {
    // ml_dsa::Seed is a fixed-size Key type; construct via KeyInit on the Seed? In 0.1.2
    // Seed re-exports from crypto-common: TryFrom<Vec> path used elsewhere in this lab.
    let key = <ml_dsa::Seed as TryFrom<Vec<u8>>>::try_from(b.to_vec())
        .expect("32 bytes is exact Seed size for ML-DSA-65");
    key
}

/// Recovery identity: pk bytes are a pure function of (entropy, index).
pub fn derive_mldsa_pk_bytes(entropy: &[u8; 32], index: u64) -> Vec<u8> {
    let sk = derive_mldsa_signing_key(entropy, index);
    use ml_dsa::Keypair;
    sk.verifying_key().to_bytes().as_slice().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::sig::PqSignature;
    use ml_dsa::{Signer as _, SignatureEncoding as _, Verifier as _};

    fn entropy() -> [u8; 32] {
        let mut e = [0u8; 32];
        for (i, b) in b"cipherseed-entropy-lab-32byte!".iter().take(32).enumerate() {
            e[i] = *b;
        }
        e
    }

    #[test]
    fn deterministic_keygen_from_same_entropy_and_index() {
        let e = entropy();
        let sk1 = derive_mldsa_signing_key(&e, 0);
        let sk2 = derive_mldsa_signing_key(&e, 0);
        assert_eq!(sk1.verifying_key().to_bytes().as_slice(), sk2.verifying_key().to_bytes().as_slice());
    }

    #[test]
    fn index_splits_keys() {
        let e = entropy();
        let k0 = derive_mldsa_signing_key(&e, 0);
        let k1 = derive_mldsa_signing_key(&e, 1);
        assert_ne!(k0.verifying_key().to_bytes().as_slice(), k1.verifying_key().to_bytes().as_slice());
    }

    #[test]
    fn restore_from_mnemonic_equivalent_entropy_reproduces_pk() {
        // wallet restore: same entropy -> same PQ pk. (mnemonic->entropy is upstream
        // CipherSeed logic; the PQ layer only needs entropy.)
        let e = entropy();
        let sk_first = derive_mldsa_signing_key(&e, 0);
        let pk_first = sk_first.verifying_key().to_bytes().as_slice().to_vec();
        // simulate restore-from-seed-words: same entropy, fresh process state
        let sk_restored = derive_mldsa_signing_key(&e, 0);
        assert_eq!(pk_first, sk_restored.verifying_key().to_bytes().as_slice());
    }

    #[test]
    fn sign_verify_with_derived_key() {
        let e = entropy();
        let sk = derive_mldsa_signing_key(&e, 3);
        let msg = b"pq wallet spend, derived key";
        let sig = sk.sign(msg);
        let ok = sk.verifying_key().verify(msg, &sig).is_ok();
        assert!(ok);
    }

    #[test]
    fn pk_bytes_wire_roundtrip() {
        let e = entropy();
        let sk = derive_mldsa_signing_key(&e, 0);
        let pk = sk.verifying_key().to_bytes().as_slice().to_vec();
        assert_eq!(pk.len(), PqScheme::MlDsa65.pk_bytes());
        let vk = crate::pq::pubkey::PqPubKey::from_bytes(PqScheme::MlDsa65, &pk).expect("decode");
        let sig = PqSignature { scheme: PqScheme::MlDsa65, bytes: sk.sign(b"roundtrip").to_bytes().as_slice().to_vec() };
        assert!(vk.verify(&sig, b"roundtrip").unwrap());
    }

    #[test]
    fn derived_keys_differ_across_entropies() {
        let mut e2 = entropy();
        e2[0] ^= 1;
        let a = derive_mldsa_signing_key(&entropy(), 0).verifying_key().to_bytes();
        let b = derive_mldsa_signing_key(&e2, 0).verifying_key().to_bytes();
        assert_ne!(a.as_slice(), b.as_slice());
    }

    #[test]
    fn two_wallets_same_entropy_same_keys_no_birthday_gap() {
        // documented property (not a flaw): derivation is deterministic, so "entropy"
        // is the single root of PQ trust — exactly like CipherSeed ECC. Backup model
        // preserved: the mnemonic IS the PQ backup.
        let e = entropy();
        let a = derive_mldsa_signing_key(&e, 9).verifying_key().to_bytes();
        let b = derive_mldsa_signing_key(&e, 9).verifying_key().to_bytes();
        assert_eq!(a.as_slice(), b.as_slice());
    }
}
