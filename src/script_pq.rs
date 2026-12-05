//! Exp11 — L1 script surface: PQ spending-condition opcodes (CheckSigPq).
//!
//! Upstream surface audited (`tari/infrastructure/tari_script`):
//!   - `StackItem::Signature(CompressedCheckSigSchnorrSignature)` — ECC-only, 65 B max stack item.
//!   - `Opcode::CheckSig(msg)` pops (PublicKey, Signature) and verifies Ristretto schnorr (`script.rs::check_sig`).
//!   - `OpcodeVersion { V0 }` is the consensus gate for output scripts
//!     (`consensus_constants.rs::opcode: V0..=V0`).
//! Audit finding under test: once a CRQC exists, EVERY UTXO whose spending condition is script-based
//! is forgeable. This module prototypes the V1 fix mirroring upstream shapes (opcode discriminants,
//! version gate, stack encoding) so the fork patch becomes a mechanical port.
//!
//! Wire design (V1 opcodes, experimental discriminants 0xE0/0xE1):
//!   OP_CHECK_SIG_PQ         = 0xE0  (push 1/0)
//!   OP_CHECK_SIG_PQ_VERIFY  = 0xE1  (fail script on bad sig)
//!   encoding: [op u8][scheme u8][msg 32B] — scheme selects pk/sig lengths.
//!   stack: PqPublicKey { scheme, bytes } / PqSignature { scheme, bytes }.
//! Stack budget (standalone consensus rule upstream, MAX_STACK_ITEM_BYTES=65):
//!   PQ item = 1(type)+1(scheme)+pk|sig: Falcon 899 B, ML-DSA 1954 B; 255-item
//!   worst case 498,270 B — MAX_STACK_BYTES must be re-derived in the fork.

use crate::pq::key::{falcon_secret, mldsa_secret, PqSecretKey};
use crate::pq::pubkey::PqPubKey;
use crate::pq::scheme::PqScheme;

pub const OP_CHECK_SIG_PQ: u8 = 0xE0;
pub const OP_CHECK_SIG_PQ_VERIFY: u8 = 0xE1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScriptVersion {
    V0,
    V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptPqError {
    OpcodeNotAllowedByVersion,
    StackUnderflow,
    IncompatibleTypes,
    VerifyFailed,
    PqFormat,
}

/// PQ stack items (fork would add these as `StackItem` variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqStackItem {
    PqPublicKey { scheme: PqScheme, bytes: Vec<u8> },
    PqSignature { scheme: PqScheme, bytes: Vec<u8> },
}

impl PqStackItem {
    /// Serialized size: 1 type byte + 1 scheme byte + payload.
    pub fn wire_len(&self) -> usize {
        match self {
            PqStackItem::PqPublicKey { scheme, bytes } => 2 + bytes.len(),
            PqStackItem::PqSignature { scheme, bytes } => 2 + bytes.len(),
        }
    }
    /// The consensus-rule cap this item requires (fork MAX_STACK_ITEM_BYTES basis).
    pub fn item_cap(&self) -> usize {
        let scheme = match self {
            PqStackItem::PqPublicKey { scheme, .. } | PqStackItem::PqSignature { scheme, .. } => *scheme,
        };
        2 + scheme.pk_bytes().max(scheme.sig_max_bytes())
    }
}

pub const MAX_STACK_SIZE: usize = 255;
pub const MAX_STACK_ITEM_BYTES_V0: usize = 65;

/// V1 opcode, parsed shape mirroring upstream `Opcode::read_next`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpcodeV1 {
    CheckSigPq { scheme: PqScheme, msg: [u8; 32] },
    CheckSigPqVerify { scheme: PqScheme, msg: [u8; 32] },
}

/// Full opcode encoding length: op(1) + scheme(1) + msg(32).
pub const OP_PQ_LEN: usize = 34;

impl OpcodeV1 {
    pub fn encode(&self) -> Vec<u8> {
        let (op, scheme, msg) = match self {
            OpcodeV1::CheckSigPq { scheme, msg } => (OP_CHECK_SIG_PQ, *scheme, msg),
            OpcodeV1::CheckSigPqVerify { scheme, msg } => (OP_CHECK_SIG_PQ_VERIFY, *scheme, msg),
        };
        let mut b = vec![op, scheme.prefix()];
        b.extend_from_slice(msg);
        b
    }

    pub fn parse(bytes: &[u8]) -> Result<(usize, Self), ScriptPqError> {
        let op = *bytes.first().ok_or(ScriptPqError::OpcodeNotAllowedByVersion)?;
        let scheme = PqScheme::from_prefix(*bytes.get(1).ok_or(ScriptPqError::PqFormat)?)
            .ok_or(ScriptPqError::PqFormat)?;
        if bytes.len() < OP_PQ_LEN {
            return Err(ScriptPqError::OpcodeNotAllowedByVersion);
        }
        let mut msg = [0u8; 32];
        msg.copy_from_slice(&bytes[2..34]);
        let o = match op {
            OP_CHECK_SIG_PQ => OpcodeV1::CheckSigPq { scheme, msg },
            OP_CHECK_SIG_PQ_VERIFY => OpcodeV1::CheckSigPqVerify { scheme, msg },
            _ => return Err(ScriptPqError::OpcodeNotAllowedByVersion),
        };
        Ok((OP_PQ_LEN, o))
    }

    /// `Opcode::get_version` extension: these opcodes ARE V1.
    pub fn version(&self) -> ScriptVersion {
        ScriptVersion::V1
    }

    /// Execute with an explicit version gate — upstream consensus `opcode: V0..=Vrange`.
    pub fn execute(
        &self,
        stack: &mut Vec<PqStackItem>,
        gate: ScriptVersion,
    ) -> Result<Option<bool>, ScriptPqError> {
        // The gate is not advisory: a V1 opcode under V0-only rules aborts the script
        // before any stack mutation (fail-closed, matches upstream version-range checks).
        if gate < ScriptVersion::V1 {
            return Err(ScriptPqError::OpcodeNotAllowedByVersion);
        }
        let (scheme, msg) = match self {
            OpcodeV1::CheckSigPq { scheme, msg } | OpcodeV1::CheckSigPqVerify { scheme, msg } => (*scheme, *msg),
        };
        // pop sig then pk (reverse push order, as upstream check_sig)
        let sig = stack.pop().ok_or(ScriptPqError::StackUnderflow)?;
        let pk = stack.pop().ok_or(ScriptPqError::StackUnderflow)?;
        let (sig_bytes, sig_scheme) = match sig {
            PqStackItem::PqSignature { scheme, bytes } => (bytes, scheme),
            _ => return Err(ScriptPqError::IncompatibleTypes),
        };
        let (pk_bytes, pk_scheme) = match pk {
            PqStackItem::PqPublicKey { scheme, bytes } => (bytes, scheme),
            _ => return Err(ScriptPqError::IncompatibleTypes),
        };
        // Cross-scheme substitution guard (audit tamper axis): stack material must
        // match the opcode constant's scheme exactly.
        if sig_scheme != scheme || pk_scheme != scheme {
            return Err(ScriptPqError::IncompatibleTypes);
        }
        if pk_bytes.len() != scheme.pk_bytes() {
            return Err(ScriptPqError::PqFormat);
        }
        let pk = PqPubKey::from_bytes(scheme, &pk_bytes).map_err(|_| ScriptPqError::PqFormat)?;
        let sig = crate::pq::sig::PqSignature { scheme, bytes: sig_bytes };
        let ok = pk.verify(&sig, &msg).map_err(|_| ScriptPqError::PqFormat)?;
        match self {
            OpcodeV1::CheckSigPq { .. } => Ok(Some(ok)),
            OpcodeV1::CheckSigPqVerify { .. } => {
                if ok {
                    Ok(None)
                } else {
                    Err(ScriptPqError::VerifyFailed)
                }
            },
        }
    }
}

// Replay-binding note (mirrors upstream CheckSig docs): `msg` is a script constant, so a valid
// signature is replayable in any script sharing (pk, msg). Same caveat as ECC — binding conventions
// (output commitment as msg / input script-sig layer) carry over unchanged for PQ.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::key::{falcon_secret, mldsa_secret};

    fn falcon_key() -> (PqSecretKey, Vec<u8>) {
        let sk = falcon_secret();
        let pk = sk.public().to_bytes();
        (sk, pk)
    }

    fn mldsa_key() -> (PqSecretKey, Vec<u8>) {
        let sk = mldsa_secret();
        let pk = sk.public().to_bytes();
        (sk, pk)
    }

    fn sig_bytes(sk: &PqSecretKey, msg: &[u8; 32]) -> Vec<u8> {
        sk.sign(msg).bytes
    }

    #[test]
    fn roundtrip_parse_and_verify_falcon() {
        let (sk, pk) = falcon_key();
        let msg = [7u8; 32];
        let op = OpcodeV1::CheckSigPq { scheme: PqScheme::Falcon512, msg };
        let enc = op.encode();
        let (n, parsed) = OpcodeV1::parse(&enc).unwrap();
        assert_eq!(n, OP_PQ_LEN);
        assert_eq!(parsed, op);
        let stack = &mut vec![
            PqStackItem::PqPublicKey { scheme: PqScheme::Falcon512, bytes: pk },
            PqStackItem::PqSignature { scheme: PqScheme::Falcon512, bytes: sig_bytes(&sk, &msg) },
        ];
        assert_eq!(parsed.execute(stack, ScriptVersion::V1).unwrap(), Some(true));
    }

    #[test]
    fn tampered_sig_pushes_zero_on_checksig() {
        let (sk, pk) = falcon_key();
        let msg = [7u8; 32];
        let mut sig = sig_bytes(&sk, &msg);
        sig[5] ^= 0x40;
        let stack = &mut vec![
            PqStackItem::PqPublicKey { scheme: PqScheme::Falcon512, bytes: pk },
            PqStackItem::PqSignature { scheme: PqScheme::Falcon512, bytes: sig },
        ];
        let op = OpcodeV1::CheckSigPq { scheme: PqScheme::Falcon512, msg };
        assert_eq!(op.execute(stack, ScriptVersion::V1).unwrap(), Some(false));
    }

    #[test]
    fn verify_variant_errors_on_bad_sig_and_succeeds_when_valid() {
        // wrong-key: Verify variant FAILS the script (not pushed-zero)
        let (sk, _) = falcon_key();
        let (_, other_pk) = falcon_key();
        let msg = [9u8; 32];
        let stack = &mut vec![
            PqStackItem::PqPublicKey { scheme: PqScheme::Falcon512, bytes: other_pk },
            PqStackItem::PqSignature { scheme: PqScheme::Falcon512, bytes: sig_bytes(&sk, &msg) },
        ];
        let op = OpcodeV1::CheckSigPqVerify { scheme: PqScheme::Falcon512, msg };
        assert_eq!(op.execute(stack, ScriptVersion::V1).unwrap_err(), ScriptPqError::VerifyFailed);
        // valid sig: Verify variant returns None (stack unchanged, no push)
        let (sk2, pk2) = falcon_key();
        let stack2 = &mut vec![
            PqStackItem::PqPublicKey { scheme: PqScheme::Falcon512, bytes: pk2 },
            PqStackItem::PqSignature { scheme: PqScheme::Falcon512, bytes: sig_bytes(&sk2, &msg) },
        ];
        assert_eq!(op.execute(stack2, ScriptVersion::V1).unwrap(), None);
    }

    #[test]
    fn v0_gate_rejects_v1_opcode_fail_closed() {
        let (_, pk) = mldsa_key();
        let msg = [1u8; 32];
        let op = OpcodeV1::CheckSigPq { scheme: PqScheme::MlDsa65, msg };
        let stack = &mut vec![PqStackItem::PqPublicKey { scheme: PqScheme::MlDsa65, bytes: pk }];
        assert_eq!(
            op.execute(stack, ScriptVersion::V0).unwrap_err(),
            ScriptPqError::OpcodeNotAllowedByVersion
        );
    }

    #[test]
    fn cross_scheme_substitution_rejected() {
        let (sk, pk) = falcon_key();
        let msg = [3u8; 32];
        let stack = &mut vec![
            // pk claims ML-DSA while opcode/sig are falcon
            PqStackItem::PqPublicKey { scheme: PqScheme::MlDsa65, bytes: pk.clone() },
            PqStackItem::PqSignature { scheme: PqScheme::Falcon512, bytes: sig_bytes(&sk, &msg) },
        ];
        let op = OpcodeV1::CheckSigPq { scheme: PqScheme::Falcon512, msg };
        match op.execute(stack, ScriptVersion::V1) {
            Err(ScriptPqError::IncompatibleTypes) => {},
            other => panic!("expected IncompatibleTypes, got {other:?}"),
        }
    }

    #[test]
    fn mldsa_e2e() {
        let (sk, pk) = mldsa_key();
        let msg = [4u8; 32];
        let stack = &mut vec![
            PqStackItem::PqPublicKey { scheme: PqScheme::MlDsa65, bytes: pk },
            PqStackItem::PqSignature { scheme: PqScheme::MlDsa65, bytes: sig_bytes(&sk, &msg) },
        ];
        let op = OpcodeV1::CheckSigPq { scheme: PqScheme::MlDsa65, msg };
        assert_eq!(op.execute(stack, ScriptVersion::V1).unwrap(), Some(true));
    }

    #[test]
    fn stack_budget_rederivation_documented() {
        assert_eq!(MAX_STACK_ITEM_BYTES_V0, 65);
        // caps per PQ item type (1 type + 1 scheme + largest material)
        assert_eq!(2 + PqScheme::Falcon512.pk_bytes().max(PqScheme::Falcon512.sig_max_bytes()), 899);
        assert_eq!(2 + PqScheme::MlDsa65.pk_bytes().max(PqScheme::MlDsa65.sig_max_bytes()), 3311);
        // fork must re-derive MAX_STACK_BYTES for these caps
        assert_eq!(MAX_STACK_SIZE * 3311, 844_305);
        // wire_len sanity on real items
        assert_eq!(PqStackItem::PqSignature { scheme: PqScheme::MlDsa65, bytes: vec![0u8; PqScheme::MlDsa65.sig_max_bytes()] }.wire_len(), 3311);
    }

    #[test]
    fn fork_discriminant_governance_guard_script() {
        // mirrors H8 kernel guard for the SCRIPT surface: experimental discriminants
        // 0xE0/0xE1 must be distinct, out of V0 opcode space, and parse/roundtrip.
        assert_ne!(OP_CHECK_SIG_PQ, OP_CHECK_SIG_PQ_VERIFY);
        // keep out of the legacy opcode byte range the ledger uses today (0x60..0xB4 region)
        for op in [OP_CHECK_SIG_PQ, OP_CHECK_SIG_PQ_VERIFY] {
            assert!(op >= 0xC0, "PQ opcode collides with legacy opcode space: {op:#x}");
        }
        // full roundtrip for both variants
        let msg = [0u8; 32];
        let a = OpcodeV1::parse(&OpcodeV1::CheckSigPq { scheme: PqScheme::Falcon512, msg }.encode()).unwrap();
        assert_eq!(a.1, OpcodeV1::CheckSigPq { scheme: PqScheme::Falcon512, msg });
        let b = OpcodeV1::parse(&OpcodeV1::CheckSigPqVerify { scheme: PqScheme::MlDsa65, msg }.encode()).unwrap();
        assert_eq!(b.1, OpcodeV1::CheckSigPqVerify { scheme: PqScheme::MlDsa65, msg });
    }

    #[test]
    fn pq_script_sig_bytes_meterable() {
        // D2 check (audit port-duty): the PQ stack items' wire bytes are exactly what
        // the fork crypto_bytes term would add for the input script-signature path:
        // item wire_len = 2 (type + scheme) + material — assert the accounting math
        // the fork weight::calculate_body must add for a PQ script sig carrier.
        let (_sk, pk) = { let sk = mldsa_secret(); (sk.clone(), sk.public().to_bytes()) };
        let msg = [0xAA; 32];
        let sig = { let sk = mldsa_secret(); let mut s = sk.sign(&msg).bytes; s.truncate(PqScheme::MlDsa65.sig_max_bytes()); s };
        let pk_item = PqStackItem::PqPublicKey { scheme: PqScheme::MlDsa65, bytes: pk };
        let sig_item = PqStackItem::PqSignature { scheme: PqScheme::MlDsa65, bytes: sig };
        // per the fork meter: sig.len() + pk.len() (same shape as kernel pq_sig metering)
        let meter = sig_item.wire_len() - 2 + pk_item.wire_len() - 2;
        assert_eq!(meter, PqScheme::MlDsa65.sig_max_bytes() + PqScheme::MlDsa65.pk_bytes());
        // and the item wire_len itself is what rides in the input script blob:
        assert_eq!(pk_item.wire_len() + sig_item.wire_len(), meter + 4);
    }
}
