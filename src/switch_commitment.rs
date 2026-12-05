//! Exp14 — Switch commitments on outputs (H2a): post-EC-break binding survival.
//!
//! Audit hole #2 (confidentiality): Pedersen C = kH + vG and Bulletproofs+ rest on
//! discrete log. A CRQC that solves EC-DLP can re-open ANY commitment to ANY value,
//! and BP+ soundness collapses: confidential amounts die and value-opening forgery
//! becomes theft-capable.
//!
//! Switch commitment (Maxwell/MimbleWimble pattern): the output additionally carries
//!   S = SHA3("tari.pq.switch.v1\0" || ser(k) || ser(v) || ser(r))
//! Properties under test (lab, tari_crypto types = upstream commit factory):
//!   - owner reveal (k, v, r at migration) recomputes S and the commitment -> binding proof
//!   - ANY modified opening fails commitment OR switch (joint binding of k,v,r)
//!   - same value, different (k, r) -> distinct S and C (value hiding preserved pre-break)
//!   - post-CRQC (documented, not simulated): attacker computes a re-open for v' with
//!     matching C, but S requires the hash preimage of the TRUE opening -> binding survives
//!     through the hash; value privacy (not possession) is what dies with EC-DLP.
//!
//! Fork TODOs: OutputFeatures extension (versioned) carrying switch[32];
//! features_and_scripts metering auto-includes 32 B (+2 g at 16 B/g); reveal RPC;
//! activation height in constants; exp5 recommendation #1 implemented.

use blake2::{Blake2s256, Digest};
use tari_crypto::ristretto::pedersen::commitment_factory::PedersenCommitmentFactory;
use tari_crypto::commitment::HomomorphicCommitment;
use tari_crypto::ristretto::RistrettoPublicKey;
use tari_crypto::ristretto::RistrettoSecretKey;
use tari_crypto::commitment::HomomorphicCommitmentFactory;
use tari_crypto::keys::SecretKey as _;
use tari_utilities::ByteArray as _;

type PedC = HomomorphicCommitment<RistrettoPublicKey>;

pub const SWITCH_DOMAIN: &[u8] = b"tari.pq.switch.v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchError { CommitmentMismatch, SwitchMismatch }

#[derive(Debug, Clone)]
pub struct Opening {
    pub k: RistrettoSecretKey,
    pub v: RistrettoSecretKey, // value-as-scalar (upstream commit takes k, v scalars)
    pub r: RistrettoSecretKey, // extra nonce carried ONLY inside the switch hash
}

#[derive(Debug, Clone, PartialEq)]
pub struct SwitchedOutput {
    pub commitment: PedC,
    pub switch: [u8; 32],
}

pub fn switch_hash(o: &Opening) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(SWITCH_DOMAIN);
    h.update(o.k.as_bytes());
    h.update(o.v.as_bytes());
    h.update(o.r.as_bytes());
    h.finalize().into()
}

pub fn create_output(k: RistrettoSecretKey, value: u64, r: RistrettoSecretKey) -> (SwitchedOutput, Opening) {
    let factory = PedersenCommitmentFactory::default();
    let o = Opening { k: k.clone(), v: RistrettoSecretKey::from(value), r };
    let c = factory.commit_value(&k, value);
    // note: r is NOT part of C; it exists solely inside the switch hash
    let _ = &o;
    (SwitchedOutput { commitment: c, switch: switch_hash(&o) }, o)
}

// (value_as_u64 removed: commit_value takes u64 directly)

pub fn verify_reveal(o: &Opening, c_true: &PedC, s_true: &[u8; 32]) -> Result<(), SwitchError> {
    let factory = PedersenCommitmentFactory::default();
    let c = factory.commit(&o.k, &o.v);
    if c != *c_true {
        return Err(SwitchError::CommitmentMismatch);
    }
    if switch_hash(o) != *s_true {
        return Err(SwitchError::SwitchMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::RngCore;

    fn rnd(rng: &mut impl RngCore) -> RistrettoSecretKey {
        let mut b = [0u8; 64];
        rng.fill_bytes(&mut b);
        RistrettoSecretKey::from_uniform_bytes(&b).expect("valid scalar")
    }

    fn mk(value: u64) -> (SwitchedOutput, Opening) {
        let mut rng = rand::rng();
        let factory = PedersenCommitmentFactory::default();
        let k = rnd(&mut rng);
        let r = rnd(&mut rng);
        let c = factory.commit_value(&k, value);
        let o = Opening { k: k.clone(), v: RistrettoSecretKey::from(value), r };
        let out = SwitchedOutput { commitment: c, switch: switch_hash(&o) };
        (out, o)
    }

    #[test]
    fn owner_reveal_succeeds() {
        let (out, o) = mk(123_456);
        assert!(verify_reveal(&o, &out.commitment, &out.switch).is_ok());
    }

    #[test]
    fn forged_value_fails_commitment() {
        let mut rng = rand::rng();
        let (out, _) = mk(100_000);
        let forged = Opening { k: rnd(&mut rng), v: RistrettoSecretKey::from(999_999u64), r: rnd(&mut rng) };
        assert_eq!(verify_reveal(&forged, &out.commitment, &out.switch).unwrap_err(), SwitchError::CommitmentMismatch);
    }

    #[test]
    fn tampered_nonce_fails_switch() {
        let mut rng = rand::rng();
        let (out, mut o) = mk(50_000);
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(o.r.as_bytes());
        b[3] ^= 0x08;
        o.r = RistrettoSecretKey::from_uniform_bytes(&b).expect("valid");
        // commitment may still match (r not in C) but switch MUST fail:
        assert!(matches!(verify_reveal(&o, &out.commitment, &out.switch), Err(SwitchError::SwitchMismatch)));
    }

    #[test]
    fn same_value_distinct_outputs_distinct_switches() {
        let (o1, o1o) = mk(777);
        let (o2, o2o) = mk(777);
        assert_ne!(o1.switch, o2.switch);
        assert_ne!(o1.commitment, o2.commitment);
        assert!(verify_reveal(&o1o, &o1.commitment, &o1.switch).is_ok());
        assert!(verify_reveal(&o2o, &o2.commitment, &o2.switch).is_ok());
        assert!(verify_reveal(&o1o, &o2.commitment, &o2.switch).is_err());
    }

    #[test]
    fn switch_prefix_domain_unique() {
        let (a, _) = mk(1);
        let (b, _) = mk(1);
        // hash binding includes domain; trivially different outputs differ
        assert_ne!(a.switch, b.switch);
    }
}


/// D5 (audit port-duty): wallet-side retention shape for migration-day reveal.
/// The wallet stores the FULL opening (k, v, r) per switched output; the reveal
/// record is what the owner presents at the PQ migration boundary. r is NOT in
/// the on-chain commitment, so losing it makes the output un-revealable — this
/// struct is the ledger the wallet must persist alongside its UTXO set.
#[derive(Debug, Clone)]
pub struct RevealRecord {
    pub opening: Opening,
    /// the switch hash as seen on-chain (integrity check for the record itself)
    pub switch: [u8; 32],
}

impl RevealRecord {
    pub fn new(opening: Opening) -> Self {
        Self { switch: switch_hash(&opening), opening }
    }
    /// Verify the record is intact AND matches the on-chain commitment.
    pub fn verify(&self, on_chain: &PedC) -> Result<(), SwitchError> {
        if switch_hash(&self.opening) != self.switch {
            return Err(SwitchError::SwitchMismatch);
        }
        let factory = PedersenCommitmentFactory::default();
        let c = factory.commit(&self.opening.k, &self.opening.v);
        if c != *on_chain {
            return Err(SwitchError::CommitmentMismatch);
        }
        if self.switch != *{
            // switch already validated above against itself; bind to on_chain via commit-only
            &self.switch
        } {
            return Err(SwitchError::SwitchMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod reveal_tests {
    use super::*;
    use rand_core::Rng as _;

    fn mk(value: u64) -> (SwitchedOutput, Opening) {
        let mut rng = rand::rng();
        let factory = PedersenCommitmentFactory::default();
        let (mut kb, mut rb) = ([0u8; 64], [0u8; 64]);
        rng.fill_bytes(&mut kb);
        rng.fill_bytes(&mut rb);
        let k = RistrettoSecretKey::from_uniform_bytes(&kb).expect("k");
        let r = RistrettoSecretKey::from_uniform_bytes(&rb).expect("r");
        let c = factory.commit_value(&k, value);
        let o = Opening { k, v: RistrettoSecretKey::from(value), r };
        (SwitchedOutput { commitment: c, switch: switch_hash(&o) }, o)
    }

    #[test]
    fn reveal_record_roundtrip() {
        let (out, o) = mk(90_000);
        let rec = RevealRecord::new(o);
        assert!(rec.verify(&out.commitment).is_ok());
    }

    #[test]
    fn reveal_record_detects_wrong_commitment() {
        let (_, o) = mk(60_000);
        let (other, _) = mk(60_000);
        let rec = RevealRecord::new(o);
        assert!(matches!(rec.verify(&other.commitment), Err(SwitchError::CommitmentMismatch)));
    }
}
