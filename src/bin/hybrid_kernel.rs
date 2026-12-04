// Tari PQ lab experiment 7: dual-sign hybrid kernel prototype.
//
// A versioned kernel carrying the legacy Ristretto Schnorr excess signature AND a
// post-quantum signature on the same challenge hash:
//   v1 LegacyEcc  - today's shape (ECC signature only)
//   v2 HybridDual - migration window: BOTH signatures required (AND mode)
//   v3 PurePq     - post-migration: PQ signature only
//
// Wire format: blake2s challenge over core fields; ECC part = nonce(32)||scalar(32);
// PQ part = scheme-prefix(1) || len(2, LE) || sig bytes.
//
// NOTE: production would sign Tari's domain-separated kernel challenge hash
// (DomainSeparatedConsensusHasher). This lab uses Blake2s-256 over the same
// core fields to exercise the versioning/signature layer, not balance math.

use blake2::{Blake2s256, Digest};
use rand::rng;
use tari_crypto::keys::{PublicKey, SecretKey};
use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSchnorr, RistrettoSecretKey};
use tari_utilities::hex::Hex;

// ---------------------------------------------------------------------------
// PQ scheme registry
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PqScheme {
    Falcon512,
    MlDsa65,
}

impl PqScheme {
    fn prefix(self) -> u8 {
        match self {
            PqScheme::Falcon512 => 0xF1,
            PqScheme::MlDsa65 => 0xF2,
        }
    }
    fn from_prefix(b: u8) -> Result<Self, ParseError> {
        match b {
            0xF1 => Ok(PqScheme::Falcon512),
            0xF2 => Ok(PqScheme::MlDsa65),
            _ => Err(ParseError::UnknownScheme),
        }
    }
    fn name(self) -> &'static str {
        match self {
            PqScheme::Falcon512 => "Falcon-512",
            PqScheme::MlDsa65 => "ML-DSA-65",
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParseError {
    Truncated,
    BadVersion,
    UnknownScheme,
    BadPqSignature,
    BadEccHex,
    SchemeMismatch,
}

// ---------------------------------------------------------------------------
// Falcon keypair wrapper: PQClean Rust bindings expose no sk->pk derivation,
// so the pair travels together.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FalconPair {
    pk: pqcrypto_falcon::falcon512::PublicKey,
    sk: pqcrypto_falcon::falcon512::SecretKey,
}

fn falcon_keygen() -> FalconPair {
    use pqcrypto_falcon::falcon512::keypair;
    let (pk, sk) = keypair();
    FalconPair { pk, sk }
}

// ---------------------------------------------------------------------------
// PQ public key
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum PqPubKey {
    Falcon(Box<pqcrypto_falcon::falcon512::PublicKey>),
    MlDsa(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>),
}

impl PqPubKey {
    fn scheme_hint(&self) -> PqScheme {
        match self {
            PqPubKey::Falcon(_) => PqScheme::Falcon512,
            PqPubKey::MlDsa(_) => PqScheme::MlDsa65,
        }
    }

    /// Bytes-only verify path (wire-first by design).
    fn verify(&self, sig: &PqSignature, msg: &[u8]) -> Result<bool, ParseError> {
        if sig.scheme != self.scheme_hint() {
            return Err(ParseError::SchemeMismatch);
        }
        match self {
            PqPubKey::Falcon(pk) => {
                use pqcrypto_falcon::falcon512::{verify_detached_signature, DetachedSignature};
                use pqcrypto_traits::sign::DetachedSignature as _;
                let d =
                    DetachedSignature::from_bytes(&sig.bytes).map_err(|_| ParseError::BadPqSignature)?;
                Ok(verify_detached_signature(&d, msg, pk).is_ok())
            }
            PqPubKey::MlDsa(vk) => {
                use ml_dsa::{Signature, SignatureEncoding, Verifier};
                let repr: <Signature<ml_dsa::MlDsa65> as SignatureEncoding>::Repr =
                    sig.bytes.clone().try_into().map_err(|_| ParseError::BadPqSignature)?;
                let s = Signature::<ml_dsa::MlDsa65>::decode(&repr).ok_or(ParseError::BadPqSignature)?;
                Ok(vk.verify(msg, &s).is_ok())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PQ secret key
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum PqSecretKey {
    Falcon(Box<FalconPair>),
    MlDsa(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
}

impl PqSecretKey {
    fn scheme(&self) -> PqScheme {
        match self {
            PqSecretKey::Falcon(_) => PqScheme::Falcon512,
            PqSecretKey::MlDsa(_) => PqScheme::MlDsa65,
        }
    }

    fn sign(&self, msg: &[u8]) -> PqSignature {
        let bytes = match self {
            PqSecretKey::Falcon(p) => {
                use pqcrypto_falcon::falcon512::detached_sign;
                use pqcrypto_traits::sign::DetachedSignature as _;
                detached_sign(msg, &p.sk).as_bytes().to_vec()
            }
            PqSecretKey::MlDsa(sk) => {
                use ml_dsa::{SignatureEncoding, Signer};
                sk.sign(msg).to_bytes().as_slice().to_vec()
            }
        };
        PqSignature {
            scheme: self.scheme(),
            bytes,
        }
    }

    fn public(&self) -> PqPubKey {
        match self {
            PqSecretKey::Falcon(p) => PqPubKey::Falcon(Box::new(p.pk.clone())),
            PqSecretKey::MlDsa(sk) => {
                use ml_dsa::Keypair;
                PqPubKey::MlDsa(Box::new(sk.verifying_key()))
            }
        }
    }
}

fn mldsa_keygen() -> PqSecretKey {
    use ml_dsa::Generate;
    let mut rng = rng();
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::try_generate_from_rng(&mut rng)
        .expect("mldsa keygen");
    PqSecretKey::MlDsa(Box::new(sk))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PqSignature {
    scheme: PqScheme,
    bytes: Vec<u8>,
}

// ---------------------------------------------------------------------------
// The hybrid kernel
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KernelVersion {
    LegacyEcc = 1,
    HybridDual = 2,
    PurePq = 3,
}

impl KernelVersion {
    fn n(self) -> u8 {
        self as u8
    }
    fn from_n(b: u8) -> Result<Self, ParseError> {
        match b {
            1 => Ok(KernelVersion::LegacyEcc),
            2 => Ok(KernelVersion::HybridDual),
            3 => Ok(KernelVersion::PurePq),
            _ => Err(ParseError::BadVersion),
        }
    }
}

#[derive(Clone)]
struct HybridKernel {
    version: KernelVersion,
    features: u8,
    fee: u64,
    lock_height: u64,
    excess: [u8; 32],
    ecc_sig: Option<RistrettoSchnorr>,
    pq_sig: Option<PqSignature>,
}

const CORE_LEN: usize = 1 + 1 + 8 + 8 + 32; // version, features, fee, lock, excess

impl HybridKernel {
    fn new(version: KernelVersion) -> Self {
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
    fn core_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(CORE_LEN);
        v.push(self.version.n());
        v.push(self.features);
        v.extend_from_slice(&self.fee.to_le_bytes());
        v.extend_from_slice(&self.lock_height.to_le_bytes());
        v.extend_from_slice(&self.excess);
        v
    }

    fn challenge(&self) -> [u8; 32] {
        let mut h = Blake2s256::new();
        h.update(self.core_bytes());
        h.finalize().into()
    }

    fn sign_ecc(&mut self, sk: &RistrettoSecretKey) {
        let mut rng = rng();
        self.ecc_sig = Some(RistrettoSchnorr::sign(sk, self.challenge(), &mut rng).expect("ecc sign"));
    }

    fn sign_pq(&mut self, sk: &PqSecretKey) {
        let msg = self.challenge();
        self.pq_sig = Some(sk.sign(&msg));
    }

    /// Versioned verification rules.
    fn verify(&self, pk_ecc: &RistrettoPublicKey, pk_pq: &PqPubKey) -> Result<bool, ParseError> {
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
                    Some(s) => pk_pq.verify(s, &msg)?,
                    None => false,
                };
                Ok(ecc_ok && pq_ok) // AND mode: both eras must agree
            }
            KernelVersion::PurePq => match &self.pq_sig {
                Some(s) => pk_pq.verify(s, &msg),
                None => Ok(false),
            },
        }
    }

    /// Byte-exact wire format.
    fn to_wire(&self) -> Vec<u8> {
        let mut v = self.core_bytes();
        match self.version {
            KernelVersion::LegacyEcc | KernelVersion::HybridDual => {
                let s = self.ecc_sig.as_ref().expect("legacy/hybrid require ecc sig");
                v.extend_from_slice(&hex_to_32(&s.get_public_nonce().to_hex().unwrap()));
                v.extend_from_slice(&hex_to_32(&s.get_signature().to_hex().unwrap()));
            }
            KernelVersion::PurePq => {}
        }
        match self.version {
            KernelVersion::HybridDual | KernelVersion::PurePq => {
                let s = self.pq_sig.as_ref().expect("hybrid/pq require pq sig");
                v.push(s.scheme.prefix());
                v.extend_from_slice(&(s.bytes.len() as u16).to_le_bytes());
                v.extend_from_slice(&s.bytes);
            }
            KernelVersion::LegacyEcc => {}
        }
        v
    }

    fn from_wire(data: &[u8]) -> Result<Self, ParseError> {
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
            // nonce travels as a compressed point (NOT a scalar - random 32-byte
            // values exceed the field order); scalar is a canonical field element
            let nonce_hex = hex_encode(&data[pos..pos + 32]);
            let scal_hex = hex_encode(&data[pos + 32..pos + 64]);
            let nonce_pk = RistrettoPublicKey::from_hex(&nonce_hex).map_err(|_| ParseError::BadEccHex)?;
            let scalar = RistrettoSecretKey::from_hex(&scal_hex).map_err(|_| ParseError::BadEccHex)?;
            k.ecc_sig = Some(RistrettoSchnorr::new(nonce_pk, scalar));
            pos += 64;
        }
        if matches!(version, KernelVersion::HybridDual | KernelVersion::PurePq) {
            if data.len() < pos + 3 {
                return Err(ParseError::Truncated);
            }
            let scheme = PqScheme::from_prefix(data[pos])?;
            let len = u16::from_le_bytes([data[pos + 1], data[pos + 2]]) as usize;
            pos += 3;
            if data.len() < pos + len {
                return Err(ParseError::Truncated);
            }
            k.pq_sig = Some(PqSignature {
                scheme,
                bytes: data[pos..pos + len].to_vec(),
            });
        }
        Ok(k)
    }

    fn wire_len(&self) -> usize {
        self.to_wire().len()
    }
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_to_32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(core::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    out
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ecc_keypair() -> (RistrettoSecretKey, RistrettoPublicKey) {
        let mut rng = rng();
        RistrettoPublicKey::random_keypair(&mut rng)
    }

    fn falcon_pair() -> (PqSecretKey, PqPubKey) {
        let p = PqSecretKey::Falcon(Box::new(falcon_keygen()));
        let pubk = p.public();
        (p, pubk)
    }

    fn mldsa_pair() -> (PqSecretKey, PqPubKey) {
        let p = mldsa_keygen();
        let pubk = p.public();
        (p, pubk)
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
        // only ECC signed -> AND mode fails
        let mut k = HybridKernel::new(KernelVersion::HybridDual);
        k.sign_ecc(&sk);
        assert_eq!(k.verify(&pk, &fpk), Ok(false));
        // both signed -> passes
        k.sign_pq(&fsk);
        assert_eq!(k.verify(&pk, &fpk), Ok(true));
        // wire roundtrip preserves validity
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
        wire[n - 1] ^= 0xAA; // flip a sig byte
        let k2 = HybridKernel::from_wire(&wire).expect("parse");
        assert_eq!(k2.verify(&pk, &fpk), Ok(false));
    }

    #[test]
    fn wrong_ecc_key_fails_hybrid() {
        let (sk, pk) = ecc_keypair();
        let (fsk, fpk) = falcon_pair();
        let (wrong_sk, _) = ecc_keypair();
        let mut k = HybridKernel::new(KernelVersion::HybridDual);
        k.sign_ecc(&wrong_sk); // signed by the wrong key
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
        // replay a's PQ signature on kernel b (different challenge)
        let mut b = HybridKernel::new(KernelVersion::PurePq);
        b.fee = 2;
        b.pq_sig = a.pq_sig.clone();
        assert_eq!(b.verify(&ecc_keypair().1, &fpk), Ok(false));
    }

    #[test]
    fn unknown_scheme_prefix_rejected() {
        assert_eq!(PqScheme::from_prefix(0x99), Err(ParseError::UnknownScheme));
    }

    #[test]
    fn truncated_wire_rejected() {
        let (sk, pk) = ecc_keypair();
        let mut k = HybridKernel::new(KernelVersion::LegacyEcc);
        k.sign_ecc(&sk);
        let wire = k.to_wire();
        assert!(HybridKernel::from_wire(&wire[..wire.len() - 10]).is_err());
        let _ = pk;
    }
}

// ---------------------------------------------------------------------------
// demo binary: wire sizes + verification across all versions/schemes
// ---------------------------------------------------------------------------

fn gen_falcon() -> (PqSecretKey, PqPubKey) {
    let s = PqSecretKey::Falcon(Box::new(falcon_keygen()));
    let p = s.public();
    (s, p)
}

fn gen_mldsa() -> (PqSecretKey, PqPubKey) {
    let s = mldsa_keygen();
    let p = s.public();
    (s, p)
}

fn main() {
    println!("Tari PQ lab - experiment 7: dual-sign hybrid kernel prototype\n");

    let mut rng = rng();
    let (sk, pk) = RistrettoPublicKey::random_keypair(&mut rng);
    let dummy_pq = mldsa_keygen().public();

    let mut v1 = HybridKernel::new(KernelVersion::LegacyEcc);
    v1.sign_ecc(&sk);
    println!(
        "v1 LegacyEcc                 | wire {:>4} B | verify {:?}",
        v1.wire_len(),
        v1.verify(&pk, &dummy_pq).unwrap_or(false)
    );

    for (name, maker) in [("Falcon-512", gen_falcon as fn() -> (PqSecretKey, PqPubKey)), ("ML-DSA-65", gen_mldsa)] {
        let (fsk, fpk) = maker();
        let mut v2 = HybridKernel::new(KernelVersion::HybridDual);
        v2.sign_ecc(&sk);
        v2.sign_pq(&fsk);
        let wire = v2.to_wire();
        let k2 = HybridKernel::from_wire(&wire).expect("parse");
        println!(
            "v2 HybridDual + {:<9}  | wire {:>4} B | verify {:?} (roundtrip)",
            name,
            v2.wire_len(),
            k2.verify(&pk, &fpk).unwrap_or(false)
        );

        let mut v3 = HybridKernel::new(KernelVersion::PurePq);
        v3.sign_pq(&fsk);
        let wire3 = v3.to_wire();
        let k3 = HybridKernel::from_wire(&wire3).expect("parse");
        println!(
            "v3 PurePq       {:<9}  | wire {:>4} B | verify {:?} (roundtrip)",
            name,
            v3.wire_len(),
            k3.verify(&pk, &fpk).unwrap_or(false)
        );
    }

    println!("\nMigration path: v1 (today) -> v2 dual mandatory at height A (AND mode) ->");
    println!("v3 at sunset height B (PQ only; ECC sig dropped from wire).");
}
