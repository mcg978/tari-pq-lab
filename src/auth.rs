//! L2 hybrid authorization (library form) — versioned sr25519 + PQ authorization sets.
//! Extracted from experiment 8 so the integration test can compose transactions.

use crate::{PqPubKey, PqSignature};
use tari_ootle_sr25519::SigningContext;
use tari_template_lib_types::crypto::{RistrettoPublicKeyBytes, Sr25519SignatureBytes};

/// Lab signing context (production uses TRANSACTION_SIGNING_CONTEXT domains).
pub const CTX: SigningContext<'static> = SigningContext::new(b"tari.pq.lab.l2.auth.v1");

/// Per-surface domain separation (H4, audit fix): BOTH legs sign/verify a
/// surface-tagged message. Cross-surface replay of an authorization fails both
/// legs. Fork TODO: mirror the surface set from Ootle's TRANSACTION_SIGNING_CONTEXT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthSurface {
    Transaction,
    Registration,
    Governance,
}

impl AuthSurface {
    pub fn tag(self) -> &'static [u8] {
        match self {
            AuthSurface::Transaction => b"tari.pq.l2.auth.tx\0",
            AuthSurface::Registration => b"tari.pq.l2.auth.reg\0",
            AuthSurface::Governance => b"tari.pq.l2.auth.gov\0",
        }
    }
    pub fn context(self) -> SigningContext<'static> {
        match self {
            AuthSurface::Transaction => SigningContext::new(b"tari.pq.lab.l2.auth.tx.v1"),
            AuthSurface::Registration => SigningContext::new(b"tari.pq.lab.l2.auth.reg.v1"),
            AuthSurface::Governance => SigningContext::new(b"tari.pq.lab.l2.auth.gov.v1"),
        }
    }
}

/// PQ-leg signed message: tag || msg (constant-length tag, no ambiguity).
pub fn tag_pq_msg(surface: AuthSurface, msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(surface.tag().len() + msg.len());
    m.extend_from_slice(surface.tag());
    m.extend_from_slice(msg);
    m
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthVersion {
    EccOnly = 1,
    Dual = 2,
    PqOnly = 3,
}

impl AuthVersion {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(AuthVersion::EccOnly),
            2 => Some(AuthVersion::Dual),
            3 => Some(AuthVersion::PqOnly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    MissingEccSig,
    MissingPqSig,
    PqVerifyFailed,
    EccVerifyFailed,
}

/// One authorization slot: versioned sr25519 + optional PQ leg.
#[derive(Clone)]
pub struct Authorization {
    pub version: AuthVersion,
    pub ecc_sig: Option<Sr25519SignatureBytes>,
    pub ecc_pk: Option<RistrettoPublicKeyBytes>,
    pub pq_sig: Option<PqSignature>,
}

impl Authorization {
    pub fn ecc_only(ecc_sig: Sr25519SignatureBytes, ecc_pk: RistrettoPublicKeyBytes) -> Self {
        Self {
            version: AuthVersion::EccOnly,
            ecc_sig: Some(ecc_sig),
            ecc_pk: Some(ecc_pk),
            pq_sig: None,
        }
    }

    pub fn dual(ecc_sig: Sr25519SignatureBytes, ecc_pk: RistrettoPublicKeyBytes, pq_sig: PqSignature) -> Self {
        Self {
            version: AuthVersion::Dual,
            ecc_sig: Some(ecc_sig),
            ecc_pk: Some(ecc_pk),
            pq_sig: Some(pq_sig),
        }
    }

    pub fn pq_only(pq_sig: PqSignature) -> Self {
        Self {
            version: AuthVersion::PqOnly,
            ecc_sig: None,
            ecc_pk: None,
            pq_sig: Some(pq_sig),
        }
    }

    pub fn wire_len(&self) -> usize {
        let mut n = 1;
        if self.ecc_sig.is_some() {
            n += 64 + 32;
        }
        if let Some(s) = &self.pq_sig {
            n += s.wire_len();
        }
        n
    }

    /// Single-authorization verification with versioned rules (AND mode in Dual),
    /// surface-tagged on BOTH legs (H4).
    pub fn verify_one(&self, surface: AuthSurface, msg: &[u8], pq_key: &PqPubKey) -> Result<bool, AuthError> {
        let pq_msg = tag_pq_msg(surface, msg);
        match self.version {
            AuthVersion::EccOnly => {
                let (sig, pk) = match (&self.ecc_sig, &self.ecc_pk) {
                    (Some(s), Some(p)) => (s, p),
                    _ => return Err(AuthError::MissingEccSig),
                };
                Ok(surface.context().verify(sig, pk, msg))
            }
            AuthVersion::Dual => {
                let (sig, pk) = match (&self.ecc_sig, &self.ecc_pk) {
                    (Some(s), Some(p)) => (s, p),
                    _ => return Err(AuthError::MissingEccSig),
                };
                let pq_sig = self.pq_sig.as_ref().ok_or(AuthError::MissingPqSig)?;
                let ecc_ok = surface.context().verify(sig, pk, msg);
                let pq_ok = pq_key
                    .verify(pq_sig, &pq_msg)
                    .map_err(|_| AuthError::PqVerifyFailed)?;
                Ok(ecc_ok && pq_ok)
            }
            AuthVersion::PqOnly => {
                let pq_sig = self.pq_sig.as_ref().ok_or(AuthError::MissingPqSig)?;
                pq_key
                    .verify(pq_sig, &pq_msg)
                    .map_err(|_| AuthError::PqVerifyFailed)
            }
        }
    }
}

/// An authorization SET as a validator checks it.
pub struct AuthSet {
    pub items: Vec<Authorization>,
}

impl AuthSet {
    /// Production path for pure-ECC sets: ONE multiscalar mul for the whole set, tagged (H4).
    pub fn verify_ecc_batch(&self, surface: AuthSurface, msg: &[u8]) -> bool {
        let items: Vec<(&Sr25519SignatureBytes, &RistrettoPublicKeyBytes, &[u8])> = self
            .items
            .iter()
            .filter_map(|a| match (&a.ecc_sig, &a.ecc_pk) {
                (Some(s), Some(p)) => Some((s, p, msg)),
                _ => None,
            })
            .collect();
        surface.context().verify_batch(&items)
    }

    /// Hybrid path: ECC legs batch-folded, PQ legs serial over the tagged message (H4).
    pub fn verify_hybrid(&self, surface: AuthSurface, msg: &[u8], pq_key: &PqPubKey) -> Result<bool, AuthError> {
        let ecc_items: Vec<(&Sr25519SignatureBytes, &RistrettoPublicKeyBytes, &[u8])> = self
            .items
            .iter()
            .filter(|a| a.ecc_sig.is_some())
            .filter_map(|a| match (&a.ecc_sig, &a.ecc_pk) {
                (Some(s), Some(p)) => Some((s, p, msg)),
                _ => None,
            })
            .collect();
        if !ecc_items.is_empty() && !surface.context().verify_batch(&ecc_items) {
            return Err(AuthError::EccVerifyFailed);
        }
        for a in &self.items {
            if matches!(a.version, AuthVersion::Dual | AuthVersion::PqOnly) {
                if !a.verify_one(surface, msg, pq_key)? {
                    return Err(AuthError::PqVerifyFailed);
                }
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tari_crypto::keys::{PublicKey, SecretKey};
    use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSecretKey};
    use tari_crypto::tari_utilities::ByteArray as _;
    use crate::pq::key::falcon_secret;

    const MSG: &[u8] = b"auth-message";
    const SURF: AuthSurface = AuthSurface::Transaction;

    fn tagged() -> Vec<u8> {
        tag_pq_msg(SURF, MSG)
    }

    fn ecc_keypair() -> (RistrettoSecretKey, RistrettoPublicKey, Sr25519SignatureBytes, RistrettoPublicKeyBytes) {
        let mut rng = rand::rng();
        let (sk, pk) = RistrettoPublicKey::random_keypair(&mut rng);
        let sig = SURF.context().sign(&sk, MSG);
        let pk_bytes = RistrettoPublicKeyBytes::from_bytes(pk.as_bytes()).expect("pk bytes");
        (sk, pk, sig, pk_bytes)
    }

    #[test]
    fn ecc_only_auth_verifies() {
        let (_sk, _pk, sig, pk) = ecc_keypair();
        let a = Authorization::ecc_only(sig, pk);
        let fpk = falcon_secret().public();
        assert!(a.verify_one(SURF, MSG, &fpk).unwrap());
        assert_eq!(a.wire_len(), 1 + 64 + 32);
    }

    #[test]
    fn dual_requires_both_legs() {
        let (_sk, _pk, esig, epkb) = ecc_keypair();
        let fsk = falcon_secret();
        let fpk = fsk.public();
        let mut a = Authorization::dual(esig, epkb, fsk.sign(&tagged()));
        assert!(a.verify_one(SURF, MSG, &fpk).unwrap());
        a.pq_sig = None;
        assert_eq!(a.verify_one(SURF, MSG, &fpk), Err(AuthError::MissingPqSig));
    }

    #[test]
    fn tampered_pq_fails_dual_and_set() {
        let (_sk, _pk, esig, epkb) = ecc_keypair();
        let fsk = falcon_secret();
        let fpk = fsk.public();
        let mut sig = fsk.sign(&tagged());
        sig.bytes[100] ^= 0xFF;
        let a = Authorization::dual(esig, epkb, sig);
        assert_eq!(a.verify_one(SURF, MSG, &fpk), Ok(false));
        let set = AuthSet { items: vec![a] };
        assert!(set.verify_hybrid(SURF, MSG, &fpk).is_err());
    }

    #[test]
    fn tampered_ecc_fails_batch() {
        let (sk1, _p1, _s1, _x1) = ecc_keypair();
        let (_sk2, _p2, _s2, p2) = ecc_keypair();
        let wrong = Authorization::ecc_only(CTX.sign(&sk1, MSG), p2);
        let set = AuthSet { items: vec![wrong] };
        assert!(!set.verify_ecc_batch(SURF, MSG));
    }

    #[test]
    fn pq_only_auth_verifies() {
        let fsk = falcon_secret();
        let fpk = fsk.public();
        let a = Authorization::pq_only(fsk.sign(&tagged()));
        assert!(a.verify_one(SURF, MSG, &fpk).unwrap());
        assert_eq!(a.wire_len(), 1 + 3 + a.pq_sig.as_ref().unwrap().bytes.len());
    }

    #[test]
    fn mixed_set_verifies_hybrid() {
        let (_sk, _pk, esig, epkb) = ecc_keypair();
        let fsk = falcon_secret();
        let fpk = fsk.public();
        let set = AuthSet {
            items: vec![
                Authorization::ecc_only(esig, epkb),
                Authorization::dual(esig, epkb, fsk.sign(&tagged())),
                Authorization::pq_only(fsk.sign(&tagged())),
            ],
        };
        assert_eq!(set.verify_hybrid(SURF, MSG, &fpk), Ok(true));
    }

    #[test]
    fn cross_surface_replay_rejected() {
        // THE H4 property: an authorization signed for Transaction fails on Governance.
        let (_sk, _pk, esig, epkb) = ecc_keypair();
        let fsk = falcon_secret();
        let fpk = fsk.public();
        let a = Authorization::dual(esig, epkb, fsk.sign(&tagged()));
        // AND-mode at single-auth level reports Ok(false); the SET-level verify_hybrid
        // escalates it to Err(PqVerifyFailed) — both reject the authorization.
        assert_eq!(a.verify_one(AuthSurface::Governance, MSG, &fpk), Ok(false));
        let set = AuthSet { items: vec![a] };
        // set-level rejection: whichever leg fires first (batched-ECC or PQ-serial)
        assert!(matches!(
            set.verify_hybrid(AuthSurface::Governance, MSG, &fpk),
            Err(AuthError::EccVerifyFailed) | Err(AuthError::PqVerifyFailed)
        ));
        // sr25519 leg rebinds too: an EccOnly authorization fails cross-surface
        let (_sk2, _pk2, esig2, epkb2) = ecc_keypair();
        let e = Authorization::ecc_only(esig2, epkb2);
        assert!(!e.verify_one(AuthSurface::Governance, MSG, &fpk).unwrap());
    }

    #[test]
    fn pq_leg_rejects_untagged_raw_message() {
        // a PQ signature over the RAW (untagged) message is valid for NO surface
        let fsk = falcon_secret();
        let fpk = fsk.public();
        let raw = Authorization::pq_only(fsk.sign(MSG));
        assert_eq!(raw.verify_one(SURF, MSG, &fpk), Ok(false));
    }

    #[test]
    fn unknown_auth_version_rejected() {
        assert!(AuthVersion::from_u8(0).is_none());
        assert!(AuthVersion::from_u8(4).is_none());
        assert_eq!(AuthVersion::from_u8(2), Some(AuthVersion::Dual));
    }
}
