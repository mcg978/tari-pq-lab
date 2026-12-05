//! PQ public key: bytes-first verify path (all verification from serialized material).

use crate::pq::{
    scheme::PqScheme,
    sig::PqSignature,
};

/// PQ public key, bytes-first: keeps the underlying key object and verifies
/// signatures from raw serialized bytes (wire-first by design).
#[derive(Clone)]
pub enum PqPubKey {
    Falcon(Box<pqcrypto_falcon::falcon512::PublicKey>),
    MlDsa(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>),
}

/// Wire decode errors for PQ material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqParseError {
    Truncated,
    UnknownScheme,
    BadPqSignature,
    SchemeMismatch,
}

impl PqPubKey {
    /// Serialized public key bytes for the scheme (registry/wire form).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            PqPubKey::Falcon(pk) => {
                use pqcrypto_traits::sign::PublicKey as _;
                pk.as_bytes().to_vec()
            },
            PqPubKey::MlDsa(vk) => {
                use ml_dsa::KeyExport as _;
                vk.to_bytes().as_slice().to_vec()
            },
        }
    }

    /// Reconstruct from bytes; length-checked against the scheme before decode.
    pub fn from_bytes(scheme: PqScheme, bytes: &[u8]) -> Result<Self, PqParseError> {
        if bytes.len() != scheme.pk_bytes() {
            return Err(PqParseError::Truncated);
        }
        match scheme {
            PqScheme::Falcon512 => {
                use pqcrypto_falcon::falcon512::PublicKey;
                use pqcrypto_traits::sign::PublicKey as _;
                let pk = PublicKey::from_bytes(bytes).map_err(|_| PqParseError::BadPqSignature)?;
                Ok(PqPubKey::Falcon(Box::new(pk)))
            },
            PqScheme::MlDsa65 => {
                use ml_dsa::{common, KeyInit, VerifyingKey, MlDsa65};
                let key = common::Key::<VerifyingKey<MlDsa65>>::try_from(bytes.to_vec())
                    .map_err(|_| PqParseError::BadPqSignature)?;
                Ok(PqPubKey::MlDsa(Box::new(VerifyingKey::<MlDsa65>::new(&key))))
            },
        }
    }

    /// Scheme this key belongs to (from the variant, which the registry encodes).
    pub fn scheme_hint(&self) -> PqScheme {
        match self {
            PqPubKey::Falcon(_) => PqScheme::Falcon512,
            PqPubKey::MlDsa(_) => PqScheme::MlDsa65,
        }
    }

    /// Bytes-only verification: parses the signature blob and verifies the message.
    pub fn verify(&self, sig: &PqSignature, msg: &[u8]) -> Result<bool, PqParseError> {
        if sig.scheme != self.scheme_hint() {
            return Err(PqParseError::SchemeMismatch);
        }
        match self {
            PqPubKey::Falcon(pk) => {
                use pqcrypto_falcon::falcon512::{verify_detached_signature, DetachedSignature};
                use pqcrypto_traits::sign::DetachedSignature as _;
                let d = DetachedSignature::from_bytes(&sig.bytes)
                    .map_err(|_| PqParseError::BadPqSignature)?;
                Ok(verify_detached_signature(&d, msg, pk).is_ok())
            }
            PqPubKey::MlDsa(vk) => {
                use ml_dsa::{Signature, SignatureEncoding, Verifier};
                let repr: <Signature<ml_dsa::MlDsa65> as SignatureEncoding>::Repr =
                    sig.bytes
                        .clone()
                        .try_into()
                        .map_err(|_| PqParseError::BadPqSignature)?;
                let s = Signature::<ml_dsa::MlDsa65>::decode(&repr)
                    .ok_or(PqParseError::BadPqSignature)?;
                Ok(vk.verify(msg, &s).is_ok())
            }
        }
    }
}
