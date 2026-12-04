//! L1 hybrid kernel (library form) — versioned dual-sign kernel prototype.
//! Extracted verbatim from experiment 7 so the integration test can compose blocks.
//!
//! v1 LegacyEcc | v2 HybridDual (AND mode) | v3 PurePq
//! Wire: version(1) features(1) fee(8) lock(8) excess(32)
//!       [+ nonce-point(32) scalar(32)] [+ pq_prefix(1) len(2) sig]

use blake2::{Blake2s256, Digest};
use tari_crypto::keys::PublicKey as _;
use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSchnorr, RistrettoSecretKey};
use tari_crypto::tari_utilities::hex::Hex;
use crate::{PqPubKey, PqSignature};

pub use crate::pq::pubkey::PqParseError;

/// Wire/parse errors for the hybrid kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Truncated,
    BadVersion,
    UnknownScheme,
    BadPqSignature,
    BadEccHex,
    MissingSig,
}

/// Kernel format version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelVersion {
    LegacyEcc = 1,
    HybridDual = 2,
    PurePq = 3,
}

impl KernelVersion {
    pub fn n(self) -> u8 {
        self as u8
    }
    pub fn from_n(b: u8) -> Result<Self, ParseError> {
        match b {
            1 => Ok(KernelVersion::LegacyEcc),
            2 => Ok(KernelVersion::HybridDual),
            3 => Ok(KernelVersion::PurePq),
            _ => Err(ParseError::BadVersion),
        }
    }
}

/// Core field byte length (everything but signatures).
pub const CORE_LEN: usize = 1 + 1 + 8 + 8 + 32;

/// The dual-sign hybrid kernel.
#[derive(Clone)]
pub struct HybridKernel {
    pub version: KernelVersion,
    pub features: u8,
    pub fee: u64,
    pub lock_height: u64,
    pub excess: [u8; 32],
    pub ecc_sig: Option<RistrettoSchnorr>,
    pub pq_sig: Option<PqSignature>,
}

impl HybridKernel {
    pub fn new(version: KernelVersion) -> Self {
        Self {
            version,
            features: 0,
            fee: 5000,
            lock_height: 0,
            excess: [0u8; 32],
            ecc_sig: None,
            pq_sig: None,
        }
    }

    /// Preimage of the kernel challenge hash (all fields except signatures).
    pub fn core_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(CORE_LEN);
        v.push(self.version.n());
        v.push(self.features);
        v.extend_from_slice(&self.fee.to_le_bytes());
        v.extend_from_slice(&self.lock_height.to_le_bytes());
        v.extend_from_slice(&self.excess);
        v
    }

    pub fn challenge(&self) -> [u8; 32] {
        let mut h = Blake2s256::new();
        h.update(self.core_bytes());
        h.finalize().into()
    }

    pub fn sign_ecc(&mut self, sk: &RistrettoSecretKey) {
        let mut rng = rand::rng();
        self.ecc_sig = Some(RistrettoSchnorr::sign(sk, self.challenge(), &mut rng).expect("ecc sign"));
    }

    pub fn sign_pq(&mut self, sk: &crate::PqSecretKey) {
        let msg = self.challenge();
        self.pq_sig = Some(sk.sign(&msg));
    }

    /// Versioned verification rules (AND mode for the hybrid era).
    pub fn verify(&self, pk_ecc: &RistrettoPublicKey, pk_pq: &PqPubKey) -> Result<bool, ParseError> {
        let msg = self.challenge();
        match self.version {
            KernelVersion::LegacyEcc => Ok(self
                .ecc_sig
                .as_ref()
                .map(|s| s.verify(pk_ecc, msg))
                .unwrap_or(false)),
            KernelVersion::HybridDual => {
                let ecc_ok = self
                    .ecc_sig
                    .as_ref()
                    .map(|s| s.verify(pk_ecc, msg))
                    .unwrap_or(false);
                let pq_ok = match &self.pq_sig {
                    Some(s) => pk_pq.verify(s, &msg).map_err(|_| ParseError::BadPqSignature)?,
                    None => false,
                };
                Ok(ecc_ok && pq_ok)
            }
            KernelVersion::PurePq => match &self.pq_sig {
                Some(s) => pk_pq.verify(s, &msg).map_err(|_| ParseError::BadPqSignature),
                None => Ok(false),
            },
        }
    }

    /// Byte-exact wire format.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut v = self.core_bytes();
        match self.version {
            KernelVersion::LegacyEcc | KernelVersion::HybridDual => {
                let s = self.ecc_sig.as_ref().expect("legacy/hybrid require ecc sig");
                v.extend_from_slice(&hex_to_32(&s.get_public_nonce().to_hex()));
                v.extend_from_slice(&hex_to_32(&s.get_signature().to_hex()));
            }
            KernelVersion::PurePq => {}
        }
        match self.version {
            KernelVersion::HybridDual | KernelVersion::PurePq => {
                let s = self.pq_sig.as_ref().expect("hybrid/pq require pq sig");
                v.extend_from_slice(&s.to_wire());
            }
            KernelVersion::LegacyEcc => {}
        }
        v
    }

    pub fn from_wire(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < CORE_LEN {
            return Err(ParseError::Truncated);
        }
        let version = KernelVersion::from_n(data[0])?;
        let features = data[1];
        let fee = u64::from_le_bytes(data[2..10].try_into().unwrap());
        let lock_height = u64::from_le_bytes(data[10..18].try_into().unwrap());
        let mut excess = [0u8; 32];
        excess.copy_from_slice(&data[18..50]);
        let mut k = HybridKernel {
            version,
            features,
            fee,
            lock_height,
            excess,
            ecc_sig: None,
            pq_sig: None,
        };
        let mut pos = CORE_LEN;
        if matches!(version, KernelVersion::LegacyEcc | KernelVersion::HybridDual) {
            if data.len() < pos + 64 {
                return Err(ParseError::Truncated);
            }
            // nonce travels as a compressed POINT (random 32-byte values are rarely
            // valid scalars); decode via PublicKey, never SecretKey.
            let nonce_hex = hex_encode(&data[pos..pos + 32]);
            let scal_hex = hex_encode(&data[pos + 32..pos + 64]);
            let nonce_pk = RistrettoPublicKey::from_hex(&nonce_hex).map_err(|_| ParseError::BadEccHex)?;
            let scalar = RistrettoSecretKey::from_hex(&scal_hex).map_err(|_| ParseError::BadEccHex)?;
            k.ecc_sig = Some(RistrettoSchnorr::new(nonce_pk, scalar));
            pos += 64;
        }
        if matches!(version, KernelVersion::HybridDual | KernelVersion::PurePq) {
            let (sig, used) = PqSignature::from_wire(&data[pos..]).ok_or(ParseError::Truncated)?;
            let _scheme = sig.scheme;
            k.pq_sig = Some(sig);
            pos += used;
        }
        Ok(k)
    }

    pub fn wire_len(&self) -> usize {
        self.to_wire().len()
    }
}

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hex_to_32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(core::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::key::{falcon_secret, mldsa_secret};

    fn ecc_keypair() -> (RistrettoSecretKey, RistrettoPublicKey) {
        let mut rng = rand::rng();
        RistrettoPublicKey::random_keypair(&mut rng)
    }

    fn falcon_pair() -> (crate::PqSecretKey, PqPubKey) {
        let s = falcon_secret();
        let p = s.public();
        (s, p)
    }

    fn mldsa_pair() -> (crate::PqSecretKey, PqPubKey) {
        let s = mldsa_secret();
        let p = s.public();
        (s, p)
    }

    #[test]
    fn legacy_ecc_roundtrip_and_verify() {
        let (sk, pk) = ecc_keypair();
        let mut k = HybridKernel::new(KernelVersion::LegacyEcc);
        k.sign_ecc(&sk);
        let wire = k.to_wire();
        let k2 = HybridKernel::from_wire(&wire).expect("parse");
        assert_eq!(k2.verify(&pk, &mldsa_pair().1), Ok(true));
        assert_eq!(wire.len(), 114); // 50 core + 64 ecc
    }

    #[test]
    fn hybrid_dual_requires_both_signatures() {
        let (sk, pk) = ecc_keypair();
        let (fsk, fpk) = falcon_pair();
        let mut k = HybridKernel::new(KernelVersion::HybridDual);
        k.sign_ecc(&sk);
        assert_eq!(k.verify(&pk, &fpk), Ok(false)); // only ECC -> AND fails
        k.sign_pq(&fsk);
        assert_eq!(k.verify(&pk, &fpk), Ok(true));
        let wire = k.to_wire();
        let k2 = HybridKernel::from_wire(&wire).expect("parse");
        assert_eq!(k2.verify(&pk, &fpk), Ok(true));
    }

    #[test]
    fn tampered_pq_sig_fails_hybrid() {
        let (sk, pk) = ecc_keypair();
        let (fsk, fpk) = falcon_pair();
        let mut k = HybridKernel::new(KernelVersion::HybridDual);
        k.sign_ecc(&sk);
        k.sign_pq(&fsk);
        let mut wire = k.to_wire();
        let n = wire.len();
        wire[n - 1] ^= 0xAA;
        let k2 = HybridKernel::from_wire(&wire).expect("parse");
        assert_eq!(k2.verify(&pk, &fpk), Ok(false));
    }

    #[test]
    fn wrong_ecc_key_fails_hybrid() {
        let (sk, pk) = ecc_keypair();
        let (fsk, fpk) = falcon_pair();
        let (wrong_sk, _) = ecc_keypair();
        let mut k = HybridKernel::new(KernelVersion::HybridDual);
        k.sign_ecc(&wrong_sk);
        k.sign_pq(&fsk);
        assert_eq!(k.verify(&pk, &fpk), Ok(false));
        let _ = sk;
    }

    #[test]
    fn purepq_roundtrip_for_both_schemes() {
        for (sk, pk) in [falcon_pair(), mldsa_pair()] {
            let mut k = HybridKernel::new(KernelVersion::PurePq);
            k.sign_pq(&sk);
            let wire = k.to_wire();
            let k2 = HybridKernel::from_wire(&wire).expect("parse");
            assert_eq!(k2.verify(&ecc_keypair().1, &pk), Ok(true));
        }
    }

    #[test]
    fn cross_kernel_pq_replay_fails() {
        let (fsk, fpk) = falcon_pair();
        let mut a = HybridKernel::new(KernelVersion::PurePq);
        a.fee = 1;
        a.sign_pq(&fsk);
        let mut b = HybridKernel::new(KernelVersion::PurePq);
        b.fee = 2;
        b.pq_sig = a.pq_sig.clone();
        assert_eq!(b.verify(&ecc_keypair().1, &fpk), Ok(false));
    }

    #[test]
    fn truncated_wire_rejected() {
        let (sk, _pk) = ecc_keypair();
        let mut k = HybridKernel::new(KernelVersion::LegacyEcc);
        k.sign_ecc(&sk);
        let wire = k.to_wire();
        assert!(HybridKernel::from_wire(&wire[..wire.len() - 10]).is_err());
    }
}
