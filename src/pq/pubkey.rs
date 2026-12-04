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
