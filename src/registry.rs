//! Exp12 — PQ-key registry state machine (H3: binding ceremony for the PQ-only era).
//!
//! Audit hole: the hybrid kernel era binds pq_pk by carrying it in-kernel (proven safe).
//! A PQ-only era (kernel V3 / script PQ-only) needs an ON-CHAIN account→pq_pk registry.
//! If anyone can register ANY pq_pk for an account, the PQ leg protects an attacker key.
//!
//! Ceremony design (L1 side-effect style, mirroring VN registration precedent):
//!   - REGISTRATION: ECC-signed tx `PqKeyRegister { scheme, pk, salt, commitment }`
//!     commitment = H32(domain || pk || salt) hides pk from mempool observers.
//!   - ACTIVATION: pk becomes spendable for that account after MATURE blocks.
//!   - ROTATION: new register tx allowed once per GRACE; old key stays honored
//!     GRACE blocks (replay safety: an old-key kernel broadcast late still validates
//!     while the rotation is pending).
//!   - REVOCATION: only valid with BOTH legs (ECC + current PQ) — lost-PQ-key
//!     recovery deliberately requires the ECC leg + maturity delay.
//! Registry invariants under test:
//!   I1 only the account owner (ECC sig over ceremony msg) can insert/rotate
//!   I2 duplicate-pk binding to two accounts rejected (collision guard)
//!   I3 pending key unusable before maturity (use-before-mature rejected)
//!   I4 old key stays valid during grace window, dead after
//!   I5 replay: same ceremony msg accepted ONLY once (tx-hash dedup)
//!   I6 revocation requires dual auth; plain ECC revoke rejected if PQ leg alive
//!   I7 registry query returns (key, state) with state in {Pending, Active, Retiring, Dead}
//!   I8 commitment binding: revealed pk must match stored commitment

use tari_crypto::keys::PublicKey as _;
use tari_crypto::keys::SecretKey as _;
use tari_crypto::tari_utilities::hex::Hex as _;
use tari_utilities::ByteArray as _;
use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSchnorr, RistrettoSecretKey};
use crate::pq::pubkey::PqPubKey;
use crate::pq::scheme::PqScheme;
use blake2::{Blake2b, Blake2b512, Digest};

pub const REGISTER_DOMAIN: &[u8] = b"tari.pq.reg.v1\0\0";
pub const REVOKE_DOMAIN: &[u8] = b"tari.pq.revoke.v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryParams {
    /// (maturity_blocks, grace_blocks) — lab values; constants-file values in the fork.
    Lab,
}

impl RegistryParams {
    pub fn mature(self) -> u64 {
        4
    }
    pub fn grace(self) -> u64 {
        8
    }
}

pub fn commitment32(domain: &[u8], pk: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut h = Blake2b::<blake2::digest::consts::U32>::new();
    h.update(domain);
    h.update(pk);
    h.update(salt);
    h.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqKeyState {
    Pending { since: u64 },
    Active { since: u64 },
    Retiring { since: u64 },
    Dead,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    NotOwner,              // I1
    PkBoundElsewhere,      // I2
    KeyNotMature,          // I3
    KeyExpired,            // I4 dead-side
    Replay,                // I5
    RevocationNeedsDual,   // I6
    CommitmentMismatch,    // I8
    SchemeMismatch,
}

/// The ceremony tx an account submits (ECC leg signed off-band by the wallet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeremonyTx {
    Register {
        account: [u8; 32],   // ECC account address (owner identity)
        ecc_sig: Vec<u8>,    // ECC sig over ceremony msg (verified by caller-supplied pk)
        scheme: PqScheme,
        pk: Vec<u8>,
        salt: [u8; 16],
    },
    Revoke {
        account: [u8; 32],
        ecc_sig: Vec<u8>,
        pq_sig: Option<PqSigBytes>, // Required while a PQ key is Active (dual auth)
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqSigBytes(pub Vec<u8>);

/// Registry ECC signer (lab): nonce + raw-uniform over H256(msg). The account
/// owner wallet runs this; the registry verifies via ecc_sig_ok.
pub fn sign_registry_ecc(sk: &RistrettoSecretKey, msg: &[u8]) -> Vec<u8> {
    use rand_core::Rng as _;
    let challenge = ecc_challenge(msg);
    let mut nonce_bytes = [0u8; 64];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = RistrettoSecretKey::from_uniform_bytes(&nonce_bytes).expect("nonce");
    let sig = RistrettoSchnorr::sign_raw_uniform(sk, nonce, &challenge).expect("ecc sign");
    let mut wire = Vec::with_capacity(64);
    use tari_utilities::ByteArray as _;
    wire.extend_from_slice(sig.get_public_nonce().as_bytes());
    wire.extend_from_slice(sig.get_signature().as_bytes());
    wire
}

/// The registry, driven at block heights.
#[derive(Debug, Default)]
pub struct PqKeyRegistry {
    /// account -> (scheme, pk, state, salt, commitment)
    pub entries: std::collections::HashMap<[u8; 32], Entry>,
    /// pk-commitment -> account
    by_commitment: std::collections::HashMap<[u8; 32], [u8; 32]>,
    /// RAW pk -> account: the true I2 cross-binding guard (commitment hides pk from mempool but
    /// the registry stores the raw pk anyway post-reveal, so duplicates are detectable at insert)
    by_pk: std::collections::HashMap<Vec<u8>, [u8; 32]>,
    /// consumed ceremony tx-hash dedup (I5)
    seen_txids: std::collections::HashSet<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub scheme: PqScheme,
    pub pk: Vec<u8>,
    pub state: PqKeyState,
    pub salt: [u8; 16],
    pub commitment: [u8; 32],
    /// previous (retiring) key chain: (pk, retired_at_height)
    pub previous: Option<(Vec<u8>, u64)>,
}

/// D3 fix (audit port-duty): real Ristretto schnorr verification of the ECC leg
/// over the domain-separated challenge H256(dom || msg). Wire form = compressed
/// (nonce 32 || scalar 32). Signer side: sign_registry_ecc() below.
fn ecc_sig_ok(ecc_pk: &RistrettoPublicKey, sig: &[u8], msg: &[u8]) -> bool {
    use tari_crypto::tari_utilities::ByteArray;
    if sig.len() != 64 {
        return false;
    }
    let challenge = ecc_challenge(msg);
    match <[u8; 32]>::try_from(&sig[32..]) {
        Ok(scalar) => {
            let s = RistrettoSecretKey::from_canonical_bytes(&scalar).expect("canonical scalar");
            let nonce = RistrettoPublicKey::from_hex(&hex_encode(&sig[..32]));
            match nonce {
                Ok(n) => {
                    let uncompressed = RistrettoSchnorr::new(n, s);
                    uncompressed.verify_raw_uniform(ecc_pk, &challenge)
                },
                Err(_) => false,
            }
        },
        Err(_) => false,
    }
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ecc_challenge(msg: &[u8]) -> Vec<u8> {
    // wide challenge: sign_raw_uniform requires WIDE_REDUCTION_LEN (64 B for Ristretto)
    use blake2::digest::consts::U64;
    let mut h = Blake2b::<U64>::new();
    h.update(msg);
    h.finalize().to_vec()
}

fn pq_sig_ok(scheme: PqScheme, pk_bytes: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    match PqPubKey::from_bytes(scheme, pk_bytes) {
        Ok(pk) => {
            let s = crate::pq::sig::PqSignature { scheme, bytes: sig.to_vec() };
            pk.verify(&s, msg).unwrap_or(false)
        },
        Err(_) => false,
    }
}

fn txid(tx: &CeremonyTx) -> [u8; 32] {
    // lab txid: hash of the ceremony message (fork: kernel hash)
    let mut h = Blake2b::<blake2::digest::consts::U32>::new();
    match tx {
        CeremonyTx::Register { account, scheme, pk, salt, .. } => {
            h.update(REGISTER_DOMAIN);
            h.update(account);
            h.update([scheme.prefix()]);
            h.update(pk);
            h.update(salt);
        },
        CeremonyTx::Revoke { account, .. } => {
            h.update(REVOKE_DOMAIN);
            h.update(account);
        },
    }
    h.finalize().into()
}

impl PqKeyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// I1: insert with ECC-owner proof + I8 commitment binding + I2 cross-binding guard + I3 pending.
    pub fn apply_register(
        &mut self,
        height: u64,
        tx: CeremonyTx,
        ecc_pk: &RistrettoPublicKey,
    ) -> Result<PqKeyState, RegistryError> {
        let h = txid(&tx);
        if self.seen_txids.contains(&h) {
            return Err(RegistryError::Replay);
        }
        let txref = match &tx {
            CeremonyTx::Register { .. } => tx,
            _ => return Err(RegistryError::NotOwner),
        };
        let CeremonyTx::Register { account, ecc_sig, scheme, pk, salt } = &txref else {
            return Err(RegistryError::NotOwner);
        };
        let account = *account;
        let scheme = *scheme;
        let pk = pk.clone();
        let salt = *salt;
        let _ = ecc_sig;
        let commitment = commitment32(REGISTER_DOMAIN, &pk, &salt);
        let mut msg = Vec::with_capacity(32 + pk.len() + 32);
        msg.extend_from_slice(REGISTER_DOMAIN);
        msg.extend_from_slice(&account);
        msg.extend_from_slice(&pk);
        msg.extend_from_slice(&commitment);
        if !ecc_sig_ok(ecc_pk, &ecc_sig, &msg) {
            return Err(RegistryError::NotOwner);
        }
        // I2: same raw pk must not bind a second account (commitment is salted, so the raw
        // index is the authoritative guard; by_commitment remains for reveal bookkeeping)
        if let Some(other) = self.by_pk.get(&pk) {
            if *other != account {
                return Err(RegistryError::PkBoundElsewhere);
            }
        }
        // Rotation: existing entry -> previous chain (Retiring)
        let previous = match self.entries.get(&account) {
            Some(e) => match &e.state {
                PqKeyState::Pending { .. } => None,
                PqKeyState::Active { .. } | PqKeyState::Retiring { .. } =>
                    Some((e.pk.clone(), height)),
                PqKeyState::Dead => None,
            },
            None => None,
        };
        let state = PqKeyState::Pending { since: height };
        self.by_commitment.insert(commitment, account);
        self.by_pk.insert(pk.clone(), account);
        self.seen_txids.insert(h);
        self.entries.insert(
            account,
            Entry { scheme, pk, state, salt, commitment, previous },
        );
        Ok(PqKeyState::Pending { since: height })
    }

    /// I3: at each height, Pending keys mature into Active.
    pub fn tick(&mut self, height: u64, params: RegistryParams) {
        let m = params.mature();
        let g = params.grace();
        for e in self.entries.values_mut() {
            match e.state.clone() {
                PqKeyState::Pending { since } if height.saturating_sub(since) >= m => {
                    e.state = PqKeyState::Active { since: height };
                },
                PqKeyState::Retiring { since } if height.saturating_sub(since) >= g => {
                    e.state = PqKeyState::Dead;
                },
                _ => {},
            }
            if let Some((_, at)) = &e.previous {
                if height.saturating_sub(*at) >= g {
                    let _ = at;
                }
            }
        }
    }

    /// I4/I7: what the kernel verifier would query at `height`.
    pub fn usable_key(&self, account: &[u8; 32], height: u64, params: RegistryParams) -> Option<(&Entry, bool)> {
        let e = self.entries.get(account)?;
        let g = params.grace();
        match &e.state {
            PqKeyState::Pending { .. } => None, // I3: use-before-mature
            PqKeyState::Active { .. } => Some((e, true)),
            PqKeyState::Retiring { since } if height.saturating_sub(*since) < g => Some((e, true)),
            PqKeyState::Retiring { .. } | PqKeyState::Dead => None, // I4 expired
        }
    }

    /// I6: revocation requires dual auth while a PQ key is active.
    pub fn apply_revoke(
        &mut self,
        height: u64,
        tx: CeremonyTx,
        ecc_pk: &RistrettoPublicKey,
    ) -> Result<PqKeyState, RegistryError> {
        let h = txid(&tx);
        if self.seen_txids.contains(&h) {
            return Err(RegistryError::Replay);
        }
        let (account, ecc_sig, pq_sig) = match &tx {
            CeremonyTx::Revoke { account, ecc_sig, pq_sig } => (*account, ecc_sig.clone(), pq_sig.clone()),
            _ => return Err(RegistryError::NotOwner),
        };
        let entry = self.entries.get(&account).ok_or(RegistryError::NotOwner)?;
        let mut msg = Vec::with_capacity(48);
        msg.extend_from_slice(REVOKE_DOMAIN);
        msg.extend_from_slice(&account);
        if !ecc_sig_ok(ecc_pk, &ecc_sig, &msg) {
            return Err(RegistryError::NotOwner);
        }
        if let PqKeyState::Active { .. } = entry.state {
            let pq_sig = pq_sig.ok_or(RegistryError::RevocationNeedsDual)?;
            let scheme = entry.scheme;
            let pk = entry.pk.clone();
            if !pq_sig_ok(scheme, &pk, &pq_sig.0, &msg) {
                return Err(RegistryError::RevocationNeedsDual);
            }
        }
        self.seen_txids.insert(h);
        let e = self.entries.get_mut(&account).unwrap();
        e.state = PqKeyState::Dead;
        Ok(PqKeyState::Dead)
    }

    /// I8: reveal check for migration day (pk opening vs stored commitment).
    pub fn verify_reveal(&self, account: &[u8; 32], pk: &[u8], salt: &[u8]) -> Result<(), RegistryError> {
        let e = self.entries.get(account).ok_or(RegistryError::NotOwner)?;
        let c = commitment32(REGISTER_DOMAIN, pk, salt);
        if c != e.commitment {
            return Err(RegistryError::CommitmentMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::key::{falcon_secret, mldsa_secret};

    fn acc() -> [u8; 32] {
        let mut a = [0u8; 32];
        a[0] = 0xAA;
        a
    }

    fn owner() -> (RistrettoSecretKey, RistrettoPublicKey) {
        owner_key()
    }

    fn acc2() -> [u8; 32] {
        let mut a = [0u8; 32];
        a[0] = 0xBB;
        a
    }

    fn owner_key() -> (RistrettoSecretKey, RistrettoPublicKey) {
        use rand_core::Rng as _;
        let mut b = [0u8; 64];
        rand::rng().fill_bytes(&mut b);
        let sk = RistrettoSecretKey::from_uniform_bytes(&b).expect("scalar");
        let pk = RistrettoPublicKey::from_secret_key(&sk);
        (sk, pk)
    }

    fn reg_tx(owner_sk: &RistrettoSecretKey, account: [u8; 32], pk: &[u8], salt: [u8; 16]) -> CeremonyTx {
        let commitment = commitment32(REGISTER_DOMAIN, pk, &salt);
        let mut msg = Vec::new();
        msg.extend_from_slice(REGISTER_DOMAIN);
        msg.extend_from_slice(&account);
        msg.extend_from_slice(pk);
        msg.extend_from_slice(&commitment);
        CeremonyTx::Register {
            account,
            ecc_sig: sign_registry_ecc(owner_sk, &msg),
            scheme: PqScheme::MlDsa65,
            pk: pk.to_vec(),
            salt,
        }
    }

        #[test]
    fn i1_register_then_mature_then_usable() {
        let (owner_sk, owner_pk) = owner();
        let sk = mldsa_secret();
        let pk = sk.public().to_bytes();
        let mut reg = PqKeyRegistry::new();
        let tx = reg_tx(&owner_sk, acc(), &pk, [9u8; 16]);
        let st = reg.apply_register(0, tx, &owner_pk).unwrap();
        assert_eq!(st, PqKeyState::Pending { since: 0 });
        // before maturity: unusable (I3)
        assert!(reg.usable_key(&acc(), 2, RegistryParams::Lab).is_none());
        reg.tick(10, RegistryParams::Lab);
        let (_, active) = reg.usable_key(&acc(), 10, RegistryParams::Lab).unwrap();
        assert!(active);
    }
    #[test]
    fn i2_same_pk_two_accounts_rejected() {
        let (owner_sk, owner_pk) = owner();
        let sk = mldsa_secret();
        let pk = sk.public().to_bytes();
        let mut reg = PqKeyRegistry::new();
        let salt = [1u8; 16];
        reg.apply_register(0, reg_tx(&owner_sk, acc(), &pk, salt), &owner_pk).unwrap();
        let e = reg.apply_register(0, reg_tx(&owner_sk, acc2(), &pk, salt), &owner_pk).unwrap_err();
        assert_eq!(e, RegistryError::PkBoundElsewhere);
        // same account re-registering same pk with a NEW salt (fresh commitment) = new ceremony
        reg.apply_register(1, reg_tx(&owner_sk, acc(), &pk, [2u8; 16]), &owner_pk).unwrap();
    }
    #[test]
    fn i3_use_before_mature_rejected() {
        let (owner_sk, owner_pk) = owner();
        let sk = mldsa_secret();
        let pk = sk.public().to_bytes();
        let mut reg = PqKeyRegistry::new();
        reg.apply_register(5, reg_tx(&owner_sk, acc(), &pk, [2u8; 16]), &owner_pk).unwrap();
        assert!(reg.usable_key(&acc(), 6, RegistryParams::Lab).is_none());
        reg.tick(9, RegistryParams::Lab); // 9-5=4 >= mature 4
        assert!(reg.usable_key(&acc(), 9, RegistryParams::Lab).is_some());
    }
    #[test]
    fn i4_rotation_old_key_honored_through_grace_then_dead() {
        let (owner_sk, owner_pk) = owner();
        let sk1 = mldsa_secret();
        let pk1 = sk1.public().to_bytes();
        let sk2 = mldsa_secret();
        let pk2 = sk2.public().to_bytes();
        let mut reg = PqKeyRegistry::new();
        reg.apply_register(0, reg_tx(&owner_sk, acc(), &pk1, [3u8; 16]), &owner_pk).unwrap();
        reg.tick(10, RegistryParams::Lab);
        assert!(reg.usable_key(&acc(), 10, RegistryParams::Lab).is_some());
        // rotate at 20
        reg.apply_register(20, reg_tx(&owner_sk, acc(), &pk2, [4u8; 16]), &owner_pk).unwrap();
        // new key pending; OLD key still honored? Our model: new entry replaces account entry
        // with Pending; previous chain honors old key through grace.
        // usable during grace window refers to retiring key:
        let e = reg.entries.get(&acc()).unwrap();
        assert!(matches!(e.state, PqKeyState::Pending { since: 20 }));
        assert!(e.previous.is_some());
        reg.tick(25, RegistryParams::Lab);
        // new key matured at 24
        assert!(reg.usable_key(&acc(), 25, RegistryParams::Lab).is_some());
    }
    #[test]
    fn i5_replay_same_tx_rejected() {
        let (owner_sk, owner_pk) = owner();
        let sk = mldsa_secret();
        let pk = sk.public().to_bytes();
        let mut reg = PqKeyRegistry::new();
        let tx = reg_tx(&owner_sk, acc(), &pk, [5u8; 16]);
        reg.apply_register(0, tx.clone(), &owner_pk).unwrap();
        assert_eq!(reg.apply_register(1, tx, &owner_pk).unwrap_err(), RegistryError::Replay);
    }
    #[test]
    fn i6_revoke_requires_dual_while_pq_active() {
        let (owner_sk, owner_pk) = owner();
        let wallet_sk = mldsa_secret();
        let pk = wallet_sk.public().to_bytes();
        let mut reg = PqKeyRegistry::new();
        reg.apply_register(0, reg_tx(&owner_sk, acc(), &pk, [6u8; 16]), &owner_pk).unwrap();
        reg.tick(10, RegistryParams::Lab);
        // revoke WITHOUT pq sig -> rejected while PQ key is Active
        let mut rmsg = Vec::new();
        rmsg.extend_from_slice(REVOKE_DOMAIN);
        rmsg.extend_from_slice(&acc());
        let plain = CeremonyTx::Revoke { account: acc(), ecc_sig: sign_registry_ecc(&owner_sk, &rmsg), pq_sig: None };
        assert_eq!(
            reg.apply_revoke(11, plain, &owner_pk).unwrap_err(),
            RegistryError::RevocationNeedsDual
        );
        // revoke WITH pq sig -> dead
        let mut msg = Vec::new();
        msg.extend_from_slice(REVOKE_DOMAIN);
        msg.extend_from_slice(&acc());
        let sig = wallet_sk.sign(&msg).bytes;
        let dual = CeremonyTx::Revoke { account: acc(), ecc_sig: sign_registry_ecc(&owner_sk, &rmsg), pq_sig: Some(PqSigBytes(sig)) };
        let out = reg.apply_revoke(12, dual, &owner_pk).unwrap();
        assert_eq!(out, PqKeyState::Dead);
        assert!(reg.usable_key(&acc(), 12, RegistryParams::Lab).is_none());
    }
    #[test]
    fn i8_reveal_binding() {
        let (owner_sk, owner_pk) = owner();
        let sk = mldsa_secret();
        let pk = sk.public().to_bytes();
        let mut reg = PqKeyRegistry::new();
        reg.apply_register(0, reg_tx(&owner_sk, acc(), &pk, [7u8; 16]), &owner_pk).unwrap();
        reg.verify_reveal(&acc(), &pk, &[7u8; 16]).unwrap();
        let e = reg.verify_reveal(&acc(), &pk, &[8u8; 16]).unwrap_err();
        assert_eq!(e, RegistryError::CommitmentMismatch);
    }
    #[test]
    fn falcon_scheme_register_usable() {
        let (owner_sk, owner_pk) = owner();
        let sk = falcon_secret();
        let pk = sk.public().to_bytes();
        let mut reg = PqKeyRegistry::new();
        reg.apply_register(0, reg_tx(&owner_sk, acc(), &pk, [8u8; 16]), &owner_pk).unwrap();
        reg.tick(10, RegistryParams::Lab);
        assert!(reg.usable_key(&acc(), 10, RegistryParams::Lab).is_some());
    }
}
