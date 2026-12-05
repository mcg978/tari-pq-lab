//! H7 — p2p node identity PQ experiment (transport identity, NOT consensus).
//!
//! Model: the libp2p `PeerId` (sr25519 multihash) stays the ROUTING identity —
//! no fleet-breaking identity swap; every existing dial target keeps working.
//! On top of it we add a PQ identity certificate:
//!
//!   PQNodeCertificate {
//!       peer_id:      38-byte libp2p PeerId (raw multihash),
//!       scheme:       PqScheme (registry one-byte),
//!       pq_pub:       PqPubKey,
//!       epoch:        u64,
//!   }
//!   signed by the node's own sr25519 key with domain tag
//!   "tari.pq.nodeid.v1\0"     (constant length, H4 style)
//!
//! The certificate is what a validator publishes at registration/rotation; peers
//! verifying "this PeerId speaks PQ with key X" check the sr25519 signature against
//! the PeerId's public key and the PQ key's scheme prefix. Rotation requires epoch
//! increase (replay guard); a certificate for a different PeerId is rejected
//! (cross-host replay); unknown scheme codes fail closed.
//!
//! Audit rationale (H7): this surface is DoS-class, not fund-touching — a stolen
//! node identity enables eclipse/DoS, not balance theft. Keeping the routing key
//! ECC while adding a PQ cert gives a no-downtime migration path for the fleet:
//! phase 1 (this design) PQ cert is advisory metadata; phase 2 (a later era) it can
//! gate handshake payloads without changing routing.

use std::collections::HashMap;

use rand_core::RngCore;

use crate::pq::key::{falcon_secret, mldsa_secret, PqSecretKey};
use crate::pq::pubkey::PqPubKey;
use crate::pq::scheme::PqScheme;

pub const NODEID_TAG: &[u8] = b"tari.pq.nodeid.v1\0";

/// 38-byte libp2p PeerId placeholder raw bytes (identity multihash table).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerIdBytes(Vec<u8>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeIdError {
    /// 0x00 reserved; >0xF0 experimental
    UnknownScheme(u8),
    /// PeerId multihash must be 24..=64 bytes in practice
    BadPeerId(usize),
    /// Signature check against the sr25519 node key failed
    BadHostSignature,
    /// epoch is not newer than the last observed certificate epoch
    ReplayEpoch(u64, u64),
    /// certificate's peer_id does not match the host being verified
    WrongHost,
}

impl PeerIdBytes {
    pub fn new(bytes: Vec<u8>) -> Result<Self, NodeIdError> {
        if !(24..=64).contains(&bytes.len()) {
            return Err(NodeIdError::BadPeerId(bytes.len()));
        }
        // libp2p identity multihash: first byte 0x00 (identity) or 0x12 (sha256),
        // second is the length.
        if !matches!(bytes[0], 0x00 | 0x12) {
            return Err(NodeIdError::BadPeerId(bytes[0] as usize));
        }
        Ok(Self(bytes))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn verify_shape(&self) -> bool {
        (24..=64).contains(&self.0.len()) && matches!(self.0[0], 0x00 | 0x12)
    }
}

#[derive(Clone)]
pub struct PQNodeCertificate {
    pub peer_id: PeerIdBytes,
    pub pq_pub: PqPubKey,
    pub epoch: u64,
    /// sr25519 signature over [tag ‖ peer_id ‖ scheme ‖ epoch ‖ pq_pub]
    pub host_sig: [u8; 64],
}

impl PQNodeCertificate {
    /// Sign a new certificate. `sr_secret` is the node's libp2p sr25519 seed
    /// (the same bytes `Keypair::sr25519_from_bytes` consumes upstream).
    pub fn issue(
        peer_id: PeerIdBytes,
        pq: &PqSecretKey,
        epoch: u64,
        sr_secret: &schnorrkel::MiniSecretKey,
    ) -> Self {
        let pk = pq.public();
        let sk = sr_secret.expand(schnorrkel::ExpansionMode::Uniform);
        let msg = nodeid_signed_msg(&peer_id, pk.scheme_hint(), epoch, &pk, NODEID_TAG);
        let sig = sk.sign_simple(b"tari.pq.nodeid", &msg, &sk.to_public());
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&sig.to_bytes());
        Self {
            peer_id,
            pq_pub: pk,
            epoch,
            host_sig: sig_bytes,
        }
    }

    /// Full verification with the host sr25519 public key (from the PeerId multihash
    /// payload in production, passed explicitly here).
    pub fn verify_with_host(&self, sr_pub: &schnorrkel::PublicKey) -> Result<(), NodeIdError> {
        match self.pq_pub.scheme_hint() {
            PqScheme::Falcon512 | PqScheme::MlDsa65 => {}
            s => return Err(NodeIdError::UnknownScheme(s as u8)),
        }
        let msg = nodeid_signed_msg(&self.peer_id, self.pq_pub.scheme_hint(), self.epoch, &self.pq_pub, NODEID_TAG);
        let sig = schnorrkel::Signature::from_bytes(&self.host_sig).map_err(|_| NodeIdError::BadHostSignature)?;
        if sr_pub.verify_simple(b"tari.pq.nodeid", &msg, &sig).is_err() {
            return Err(NodeIdError::BadHostSignature);
        }
        Ok(())
    }
}

/// byte layout of the sr25519-signed payload: tag ‖ peer_id ‖ scheme ‖ epoch_be ‖ pq_pub
fn nodeid_signed_msg(peer: &PeerIdBytes, scheme: PqScheme, epoch: u64, pk: &PqPubKey, tag: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(tag.len() + peer.as_bytes().len() + 1 + 8 + pk.to_bytes().len());
    m.extend_from_slice(tag);
    m.extend_from_slice(peer.as_bytes());
    m.push(scheme as u8);
    m.extend_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(&pk.to_bytes());
    m
}

/// Rotation/replay ledger: the highest epoch accepted per PeerId.
pub struct NodeIdentityLedger {
    max_epoch: HashMap<PeerIdBytes, u64>,
}

impl Default for NodeIdentityLedger {
    fn default() -> Self {
        Self {
            max_epoch: HashMap::new(),
        }
    }
}

impl NodeIdentityLedger {
    /// Accept a certificate for `host` — rejects wrong-host certs and epoch replays.
    pub fn accept(
        &mut self,
        cert: &PQNodeCertificate,
        host: &PeerIdBytes,
        sr_pub: &schnorrkel::PublicKey,
    ) -> Result<(), NodeIdError> {
        if &cert.peer_id != host {
            return Err(NodeIdError::WrongHost);
        }
        cert.verify_with_host(sr_pub)?;
        let max = self.max_epoch.entry(cert.peer_id.clone()).or_insert(0);
        if cert.epoch <= *max {
            return Err(NodeIdError::ReplayEpoch(*max, cert.epoch));
        }
        *max = cert.epoch;
        Ok(())
    }
}

/// Convenience: issue a certificate with the lab's secret-key plumbing.
pub fn issue_falcon(peer_id: PeerIdBytes, epoch: u64, sr_seed: &[u8; 32]) -> PQNodeCertificate {
    let sk = schnorrkel::MiniSecretKey::from_bytes(sr_seed).expect("32-byte seed");
    PQNodeCertificate::issue(peer_id, &falcon_secret(), epoch, &sk)
}

pub fn issue_mldsa(peer_id: PeerIdBytes, epoch: u64, sr_seed: &[u8; 32]) -> PQNodeCertificate {
    let sk = schnorrkel::MiniSecretKey::from_bytes(sr_seed).expect("32-byte seed");
    PQNodeCertificate::issue(peer_id, &mldsa_secret(), epoch, &sk)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sr_seed() -> [u8; 32] {
        rand::random::<[u8; 32]>()
    }

    fn sr_pub(seed: &[u8; 32]) -> schnorrkel::PublicKey {
        schnorrkel::MiniSecretKey::from_bytes(seed)
            .unwrap()
            .expand(schnorrkel::ExpansionMode::Uniform)
            .to_public()
    }

    fn make_peer_id() -> PeerIdBytes {
        let body: [u8; 36] = rand::random();
        let mut raw = vec![0x00u8, 38];
        raw.extend_from_slice(&body);
        PeerIdBytes::new(raw).expect("valid multihash")
    }

    #[test]
    fn certificate_issues_and_verifies() {
        let seed = sr_seed();
        let pid = make_peer_id();
        let cert = issue_falcon(pid.clone(), 1, &seed);
        cert.verify_with_host(&sr_pub(&seed)).expect("valid cert");
    }

    #[test]
    fn tampered_epoch_fails_host_signature() {
        let seed = sr_seed();
        let pid = make_peer_id();
        let mut cert = issue_falcon(pid, 3, &seed);
        cert.epoch = 99;
        assert!(matches!(
            cert.verify_with_host(&sr_pub(&seed)),
            Err(NodeIdError::BadHostSignature)
        ));
    }

    #[test]
    fn wrong_host_rejected_by_ledger() {
        let seed = sr_seed();
        let pid = make_peer_id();
        let other = make_peer_id();
        let cert = issue_mldsa(pid, 1, &seed);
        assert!(matches!(
            NodeIdentityLedger::default().accept(&cert, &other, &sr_pub(&seed)),
            Err(NodeIdError::WrongHost)
        ));
    }

    #[test]
    fn epoch_replay_rejected_but_rotation_accepted() {
        let seed = sr_seed();
        let pid = make_peer_id();
        let cert1 = issue_falcon(pid.clone(), 5, &seed);
        let mut ledger = NodeIdentityLedger::default();
        ledger.accept(&cert1, &pid, &sr_pub(&seed)).expect("first accept");
        // exact replay (same epoch) rejected
        assert!(matches!(
            ledger.accept(&cert1, &pid, &sr_pub(&seed)),
            Err(NodeIdError::ReplayEpoch(5, 5))
        ));
        // rotation (higher epoch) accepted
        let cert2 = issue_falcon(pid.clone(), 6, &seed);
        ledger.accept(&cert2, &pid.clone(), &sr_pub(&seed)).expect("rotation");
    }

    #[test]
    fn identity_multihash_shape_is_validated() {
        assert!(PeerIdBytes::new(vec![0u8; 10]).is_err(), "too short");
        assert!(PeerIdBytes::new(vec![9u8; 40]).is_err(), "bad prefix");
        assert!(make_peer_id().verify_shape());
    }

    #[test]
    /// Wire-size accounting for the H7 design (routing identity unchanged):
    /// PeerId stays 38-52 B; the PQ cert adds scheme(1) + pq_pk + sig64 + epoch8.
    fn certificate_wire_size() {
        let pid = make_peer_id();
        let f = issue_falcon(pid.clone(), 1, &sr_seed());
        let m = issue_mldsa(pid.clone(), 1, &sr_seed());
        let cert_overhead = |c: &PQNodeCertificate| 1 + c.pq_pub.to_bytes().len() + 64 + 8;
        let f_over = cert_overhead(&f);
        let m_over = cert_overhead(&m);
        // Falcon pk 897, ML-DSA pk 1952 (measured record) + sig64 + epoch8 + scheme1
        assert_eq!(f_over, 1 + 897 + 64 + 8);
        assert_eq!(m_over, 1 + 1952 + 64 + 8);
        println!("H7 wire overhead: Falcon={f_over}B ML-DSA={m_over}B, PeerId unchanged");
    }
}
