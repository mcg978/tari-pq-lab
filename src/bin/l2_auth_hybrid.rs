// Tari PQ lab experiment 8: L2 (Ootle) auth-signature hybrid.
//
// Ootle authorization signatures today: sr25519 (Schnorrkel-compatible, over Tari
// Ristretto keys), 64 B each, all signing the SAME transaction message so the whole
// set batch-verifies in one multiscalar mul; capped at 1024/tx. This prototype adds
// a PQ leg per authorization and models the three migration eras:
//   v1 EccOnly   - today's set (batch-folded verification)
//   v2 DualMode  - ECC + PQ per authorization (AND); PQ verified independently
//   v3 PqOnly    - PQ alone (post-migration)
//
// Uses the actual Ootle sr25519 crate (path dep) + this lab's shared pq module,
// so timings/sizes are comparable with production behavior.

use tari_pq_lab::{
    PqPubKey, PqScheme, PqSecretKey, PqSignature,
    pq::pubkey::PqParseError,
};

use tari_ootle_sr25519::SigningContext;
use tari_crypto::keys::{PublicKey, SecretKey};
use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSecretKey};
use tari_crypto::tari_utilities::ByteArray;
use tari_template_lib_types::crypto::{RistrettoPublicKeyBytes, Sr25519SignatureBytes};

/// Lab signing context (production uses TRANSACTION_SIGNING_CONTEXT domains).
const CTX: SigningContext<'static> = SigningContext::new(b"tari.pq.lab.l2.auth.v1");

// ---------------------------------------------------------------------------
// Versioned authorization record
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum AuthVersion {
    EccOnly = 1,
    Dual = 2,
    PqOnly = 3,
}

impl AuthVersion {
    fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(AuthVersion::EccOnly),
            2 => Some(AuthVersion::Dual),
            3 => Some(AuthVersion::PqOnly),
            _ => None,
        }
    }
}

/// One authorization slot in a transaction's authorizer set.
/// Wire: version(1) | [ecc_sig(64) | ecc_pk(32)] | [pq_prefix+len+sig | pq_pk(len-prefixed)]
#[derive(Clone)]
struct Authorization {
    version: AuthVersion,
    ecc_sig: Option<Sr25519SignatureBytes>,
    ecc_pk: Option<RistrettoPublicKeyBytes>,
    pq_sig: Option<PqSignature>,
    pq_pk_len: usize, // pk byte length (blob follows on the wire)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AuthError {
    Truncated,
    BadVersion,
    MissingEccSig,
    MissingPqSig,
    PqVerify(PqParseError),
    EccVerifyFailed,
    PqVerifyFailed,
}

impl Authorization {
    fn ecc_only(ecc_sig: Sr25519SignatureBytes, ecc_pk: RistrettoPublicKeyBytes) -> Self {
        Self {
            version: AuthVersion::EccOnly,
            ecc_sig: Some(ecc_sig),
            ecc_pk: Some(ecc_pk),
            pq_sig: None,
            pq_pk_len: 0,
        }
    }

    fn dual(ecc_sig: Sr25519SignatureBytes, ecc_pk: RistrettoPublicKeyBytes, pq_sig: PqSignature) -> Self {
        Self {
            version: AuthVersion::Dual,
            ecc_sig: Some(ecc_sig),
            ecc_pk: Some(ecc_pk),
            pq_sig: Some(pq_sig),
            pq_pk_len: 0,
        }
    }

    fn pq_only(pq_sig: PqSignature) -> Self {
        Self {
            version: AuthVersion::PqOnly,
            ecc_sig: None,
            ecc_pk: None,
            pq_sig: Some(pq_sig),
            pq_pk_len: 0,
        }
    }

    fn wire_len(&self) -> usize {
        let mut n = 1;
        if self.ecc_sig.is_some() {
            n += 64 + 32;
        }
        if let Some(s) = &self.pq_sig {
            n += s.wire_len();
        }
        n
    }

    /// Per-authorization verification (PQ leg; ECC single check for non-batched use).
    fn verify_one(
        &self,
        msg: &[u8],
        pq_key: &PqPubKey,
    ) -> Result<bool, AuthError> {
        match self.version {
            AuthVersion::EccOnly => {
                let (sig, pk) = match (&self.ecc_sig, &self.ecc_pk) {
                    (Some(s), Some(p)) => (s, p),
                    _ => return Err(AuthError::MissingEccSig),
                };
                Ok(CTX.verify(sig, pk, msg) || false)
            }
            AuthVersion::Dual => {
                let (sig, pk) = match (&self.ecc_sig, &self.ecc_pk) {
                    (Some(s), Some(p)) => (s, p),
                    _ => return Err(AuthError::MissingEccSig),
                };
                let pq_sig = self.pq_sig.as_ref().ok_or(AuthError::MissingPqSig)?;
                let ecc_ok = CTX.verify(sig, pk, msg);
                let pq_ok = pq_key.verify(pq_sig, msg).map_err(AuthError::PqVerify)?;
                Ok(ecc_ok && pq_ok) // AND mode
            }
            AuthVersion::PqOnly => {
                let pq_sig = self.pq_sig.as_ref().ok_or(AuthError::MissingPqSig)?;
                pq_key.verify(pq_sig, msg).map_err(AuthError::PqVerify)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The transaction auth SET (what a validator actually checks)
// ---------------------------------------------------------------------------

struct AuthSet {
    items: Vec<Authorization>,
}

impl AuthSet {
    /// v1 path: production batch verification (one multiscalar mul for the whole set).
    fn verify_ecc_batch(&self, msg: &[u8]) -> bool {
        let items: Vec<(&Sr25519SignatureBytes, &RistrettoPublicKeyBytes, &[u8])> = self
            .items
            .iter()
            .filter_map(|a| match (&a.ecc_sig, &a.ecc_pk) {
                (Some(s), Some(p)) => Some((s, p, msg)),
                _ => None,
            })
            .collect();
        CTX.verify_batch(&items)
    }

    /// v2/v3 path: ECC part batched, PQ part independent per-auth (no lattice batch trick).
    fn verify_hybrid(&self, msg: &[u8], pq_key: &PqPubKey) -> Result<bool, AuthError> {
        // ECC legs in one batch
        let ecc_items: Vec<(&Sr25519SignatureBytes, &RistrettoPublicKeyBytes, &[u8])> = self
            .items
            .iter()
            .filter(|a| a.ecc_sig.is_some())
            .filter_map(|a| match (&a.ecc_sig, &a.ecc_pk) {
                (Some(s), Some(p)) => Some((s, p, msg)),
                _ => None,
            })
            .collect();
        if !ecc_items.is_empty() && !CTX.verify_batch(&ecc_items) {
            return Err(AuthError::EccVerifyFailed);
        }
        // PQ legs one by one
        for a in &self.items {
            if a.pq_sig.is_some() || a.version == AuthVersion::PqOnly {
                if !a.verify_one(msg, pq_key)? {
                    return Err(AuthError::PqVerifyFailed);
                }
            }
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn make_ecc_keypair() -> (RistrettoSecretKey, RistrettoPublicKey, Sr25519SignatureBytes, RistrettoPublicKeyBytes) {
    let mut rng = rand::rng();
    let (sk, pk) = RistrettoPublicKey::random_keypair(&mut rng);
    let sig = CTX.sign(&sk, b"auth-message");
    let pk_bytes = RistrettoPublicKeyBytes::from_bytes(pk.as_bytes())
        .expect("valid ristretto pk bytes");
    (sk, pk, sig, pk_bytes)
}

fn make_falcon_pqc() -> (PqSecretKey, PqPubKey) {
    let sk = tari_pq_lab::pq::key::falcon_secret();
    let pk = sk.public();
    (sk, pk)
}

// ---------------------------------------------------------------------------
// demo: sizes + set verification + batch-vs-PQ timing at cap scale
// ---------------------------------------------------------------------------

fn main() {
    println!("Tari PQ lab - experiment 8: L2 auth-signature hybrid\n");

    const MSG: &[u8] = b"auth-message";

    // sizes
    let (esk, _epk, esig, epkb) = make_ecc_keypair();
    let (fsk, fpk) = make_falcon_pqc();
    let fsig = fsk.sign(MSG);
    let _ = esk;

    let v1 = Authorization::ecc_only(esig, epkb);
    let v2 = Authorization::dual(esig, epkb, fsig.clone());
    let v3 = Authorization::pq_only(fsig.clone());
    println!("v1 EccOnly wire: {:>4} B", v1.wire_len());
    println!("v2 Dual    wire: {:>4} B  (Falcon-512)", v2.wire_len());
    println!("v3 PqOnly  wire: {:>4} B  (Falcon-512)", v3.wire_len());
    println!();

    // set verification
    let set = AuthSet {
        items: vec![
            Authorization::ecc_only(esig, epkb),
            Authorization::dual(esig, epkb, fsig.clone()),
        ],
    };
    println!("set verify (mixed v1+v2), ECC batch + PQ individual: {:?}", set.verify_hybrid(MSG, &fpk));
    println!("set batch-only v1 path: {}", set.verify_ecc_batch(MSG));
    println!();

    // cap-scale timing: 64 auths
    const N: usize = 64;
    let mut rng = rand::rng();
    let v1_set: Vec<Authorization> = (0..N)
        .map(|_| {
            let (_s, _p, sig, pk) = make_ecc_keypair_rand(&mut rng);
            Authorization::ecc_only(sig, pk)
        })
        .collect();
    let pq_set: Vec<PqSignature> = (0..N).map(|_| fsk.sign(MSG)).collect();

    let start = std::time::Instant::now();
    let s1 = AuthSet { items: v1_set.clone() };
    let ok1 = s1.verify_ecc_batch(MSG);
    let t_batch = start.elapsed().as_secs_f64() * 1e3;
    println!(
        "batch-verify {} ECC auths (v1 fold):        {:>7.2} ms  ({})",
        N, t_batch, ok1
    );

    let start = std::time::Instant::now();
    let ok_pq_all = pq_set.iter().all(|s| fpk.verify(s, MSG) == Ok(true));
    let t_pq = start.elapsed().as_secs_f64() * 1e3;
    println!(
        "verify {} Falcon auths (v2 PQ leg, serial): {:>7.2} ms  ({})",
        N, t_pq, ok_pq_all
    );
    println!(
        "\nAt the 1024 cap: ECC folds into one multiscalar mul; PQ cost scales linearly -"
    );
    println!("the cap/metering points must be re-derived when PQ arrives (see EXPERIMENTS.md).");
}

fn make_ecc_keypair_rand(rng: &mut rand::rngs::ThreadRng) -> (RistrettoSecretKey, RistrettoPublicKey, Sr25519SignatureBytes, RistrettoPublicKeyBytes) {
    let (sk, pk) = RistrettoPublicKey::random_keypair(rng);
    let sig = CTX.sign(&sk, b"auth-message");
    let pk_bytes = RistrettoPublicKeyBytes::from_bytes(pk.as_bytes())
        .expect("valid ristretto pk bytes");
    (sk, pk, sig, pk_bytes)
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecc_only_auth_verifies() {
        let (_sk, _pk, sig, pk) = make_ecc_keypair();
        let a = Authorization::ecc_only(sig, pk);
        let (_fsk, fpk) = make_falcon_pqc();
        assert!(a.verify_one(b"auth-message", &fpk).unwrap());
        assert_eq!(a.wire_len(), 1 + 64 + 32);
    }

    #[test]
    fn dual_requires_both_legs() {
        let (_sk, _pk, esig, epkb) = make_ecc_keypair();
        let (fsk, fpk) = make_falcon_pqc();
        // build dual but strip PQ -> AND fails
        let mut a = Authorization::dual(esig, epkb, fsk.sign(b"auth-message"));
        let msg = b"auth-message";
        assert!(a.verify_one(msg, &fpk).unwrap());
        a.pq_sig = None;
        assert_eq!(a.verify_one(msg, &fpk), Err(AuthError::MissingPqSig));
    }

    #[test]
    fn tampered_pq_fails_dual_and_set() {
        let (_sk, _pk, esig, epkb) = make_ecc_keypair();
        let (fsk, fpk) = make_falcon_pqc();
        let mut sig = fsk.sign(b"auth-message");
        sig.bytes[100] ^= 0xFF;
        let a = Authorization::dual(esig, epkb, sig);
        assert_eq!(a.verify_one(b"auth-message", &fpk), Ok(false));
        let set = AuthSet { items: vec![a] };
        assert!(set.verify_hybrid(b"auth-message", &fpk).is_err());
    }

    #[test]
    fn tampered_ecc_fails_batch() {
        // sig from sk1 presented under pk2 - the batch must reject the mismatch
        let (sk1, _p1, _s1, _x1) = make_ecc_keypair();
        let (_sk2, _p2, _s2, p2) = make_ecc_keypair();
        let wrong = Authorization::ecc_only(CTX.sign(&sk1, b"auth-message"), p2);
        let set = AuthSet { items: vec![wrong] };
        assert!(!set.verify_ecc_batch(b"auth-message"));
    }

    #[test]
    fn pq_only_auth_roundtrip() {
        let (fsk, fpk) = make_falcon_pqc();
        let a = Authorization::pq_only(fsk.sign(b"auth-message"));
        assert!(a.verify_one(b"auth-message", &fpk).unwrap());
        assert_eq!(a.wire_len(), 1 + 3 + a.pq_sig.as_ref().unwrap().bytes.len());
    }

    #[test]
    fn mixed_set_verifies_hybrid() {
        let (_sk, _pk, esig, epkb) = make_ecc_keypair();
        let (fsk, fpk) = make_falcon_pqc();
        let set = AuthSet {
            items: vec![
                Authorization::ecc_only(esig, epkb),
                Authorization::dual(esig, epkb, fsk.sign(b"auth-message")),
                Authorization::pq_only(fsk.sign(b"auth-message")),
            ],
        };
        assert_eq!(set.verify_hybrid(b"auth-message", &fpk), Ok(true));
    }

    #[test]
    fn unknown_auth_version_rejected() {
        assert!(AuthVersion::from_u8(0).is_none());
        assert!(AuthVersion::from_u8(4).is_none());
        assert_eq!(AuthVersion::from_u8(2), Some(AuthVersion::Dual));
    }
}
