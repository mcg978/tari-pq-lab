//! Signing-side PQ key wrappers.
//! Falcon: PQClean Rust bindings expose no sk->pk derivation, so the pair travels together.

use crate::pq::{pubkey::PqPubKey, scheme::PqScheme, sig::PqSignature};
use crate::PQ_SIG_HEADER_BYTES;

/// Falcon pair wrapper (no sk->pk derivation in the C bindings).
#[derive(Clone)]
pub struct FalconPair {
    pub pk: pqcrypto_falcon::falcon512::PublicKey,
    pub sk: pqcrypto_falcon::falcon512::SecretKey,
}

pub fn falcon_keygen() -> FalconPair {
    use pqcrypto_falcon::falcon512::keypair;
    let (pk, sk) = keypair();
    FalconPair { pk, sk }
}

/// PQ secret key: sign + derive public.
#[derive(Clone)]
pub enum PqSecretKey {
    Falcon(Box<FalconPair>),
    MlDsa(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
}

impl PqSecretKey {
    pub fn scheme(&self) -> PqScheme {
        match self {
            PqSecretKey::Falcon(_) => PqScheme::Falcon512,
            PqSecretKey::MlDsa(_) => PqScheme::MlDsa65,
        }
    }

    pub fn sign(&self, msg: &[u8]) -> PqSignature {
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

    pub fn public(&self) -> PqPubKey {
        match self {
            PqSecretKey::Falcon(p) => PqPubKey::Falcon(Box::new(p.pk.clone())),
            PqSecretKey::MlDsa(sk) => {
                use ml_dsa::Keypair;
                PqPubKey::MlDsa(Box::new(sk.verifying_key()))
            }
        }
    }
}

/// Falcon keypair as a secret key.
pub fn falcon_secret() -> PqSecretKey {
    PqSecretKey::Falcon(Box::new(falcon_keygen()))
}

/// ML-DSA-65 keypair from OS randomness.
pub fn mldsa_secret() -> PqSecretKey {
    use ml_dsa::Generate;
    let mut rng = rand::rng();
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::try_generate_from_rng(&mut rng)
        .expect("mldsa keygen");
    PqSecretKey::MlDsa(Box::new(sk))
}

/// Re-export for binaries wanting the header length.
pub use crate::PQ_SIG_HEADER_BYTES as PQ_HEADER_LEN;

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"module-test message";

    #[test]
    fn falcon_sign_verify_roundtrip() {
        let sk = falcon_secret();
        let pk = sk.public();
        let sig = sk.sign(MSG);
        assert_eq!(pk.verify(&sig, MSG), Ok(true));
        // wire blob roundtrip through PqSignature
        let wire = sig.to_wire();
        let (s2, used) = PqSignature::from_wire(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(pk.verify(&s2, MSG), Ok(true));
        assert!(wire.len() > PQ_SIG_HEADER_BYTES);
    }

    #[test]
    fn mldsa_sign_verify_roundtrip() {
        let sk = mldsa_secret();
        let pk = sk.public();
        let sig = sk.sign(MSG);
        assert_eq!(pk.verify(&sig, MSG), Ok(true));
        assert_eq!(sig.bytes.len(), 3309);
    }

    #[test]
    fn cross_scheme_rejected() {
        let f = falcon_secret().public();
        let m = mldsa_secret();
        let msig = m.sign(MSG);
        assert_eq!(f.verify(&msig, MSG), Err(crate::pq::pubkey::PqParseError::SchemeMismatch));
    }

    #[test]
    fn tampered_message_rejected() {
        let sk = falcon_secret();
        let pk = sk.public();
        let sig = sk.sign(b"message A");
        assert_eq!(pk.verify(&sig, b"message B"), Ok(false));
    }
}
