// Tari PQ lab integration test: mixed-era BLOCK validation across L1 and L2.
//
// Composes serialized-block artifacts:
//   L1: a block of hybrid kernels v1 (ECC) / v2 (dual) / v3 (PQ-only), all parsed
//       back from their wire bytes before verification (bytes-only path, no trust
//       in construction-time state).
//   L2: transactions carried by the block, each with a mixed sr25519+PQ
//       authorization set.
//
// Verdicts:
//   - all-honest block verifies end to end;
//   - tampering ANY single kernel (any era) or ANY auth signature fails the block
//     while every other element remains valid;
//   - an unknown kernel version or PQ scheme prefix aborts parsing (upgrade path).

use tari_crypto::keys::{PublicKey, SecretKey};
use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSecretKey};
use tari_crypto::tari_utilities::ByteArray as _;
use tari_pq_lab::auth::{Authorization, AuthSet, AuthSurface, CTX};
use tari_pq_lab::kernel::{HybridKernel, KernelVersion};
use tari_pq_lab::pq::key::{falcon_secret, mldsa_secret};
use tari_pq_lab::{PqPubKey, PqSecretKey};
use tari_template_lib_types::crypto::{RistrettoPublicKeyBytes, Sr25519SignatureBytes};

/// A "transaction" in the block: auth set (L2 leg) + its kernels (L1 legs).
struct Tx {
    auth: AuthSet,
    kernel_wires: Vec<(Vec<u8>, KernelVersion)>,
}

/// A block: kernels + transactions, with the era keys everyone trusts.
struct Block {
    kernel_wires: Vec<(Vec<u8>, KernelVersion)>,
    txs: Vec<Tx>,
}

#[derive(Debug)]
enum BlockVerdict {
    Valid,
    KernelRejected { index: usize },
    AuthRejected { tx_index: usize, reason: &'static str },
    ParseAbort { detail: &'static str },
}

/// Validate a block from serialized bytes alone (bytes-first, like a consensus node).
fn validate_block(block: &Block, pk_ecc: &RistrettoPublicKey, pk_pq: &PqPubKey, msg_l2: &[u8]) -> BlockVerdict {
    // L1: every kernel parsed from wire and version-gated
    for (i, (wire, _ver)) in block.kernel_wires.iter().enumerate() {
        let k = match HybridKernel::from_wire(wire) {
            Ok(k) => k,
            Err(e) => {
                return BlockVerdict::ParseAbort {
                    detail: match e {
                        tari_pq_lab::kernel::ParseError::BadVersion => "unknown kernel version",
                        tari_pq_lab::kernel::ParseError::UnknownScheme => "unknown PQ scheme prefix",
                        _ => "malformed kernel wire",
                    },
                }
            }
        };
        match k.verify(pk_ecc, pk_pq) {
            Ok(true) => {}
            Ok(false) => return BlockVerdict::KernelRejected { index: i },
            Err(_) => return BlockVerdict::KernelRejected { index: i },
        }
    }
    // L2: every tx's auth set (ECC batch + PQ legs)
    for (ti, tx) in block.txs.iter().enumerate() {
        let ok_ecc = tx.auth.verify_ecc_batch(AuthSurface::Transaction, msg_l2);
        let ok_pq = tx.auth.verify_hybrid(AuthSurface::Transaction, msg_l2, pk_pq);
        match (ok_ecc, ok_pq) {
            (true, Ok(true)) => {}
            (false, _) => {
                return BlockVerdict::AuthRejected {
                    tx_index: ti,
                    reason: "ECC batch failed",
                }
            }
            (_, Err(_)) | (_, Ok(false)) => {
                return BlockVerdict::AuthRejected {
                    tx_index: ti,
                    reason: "PQ leg failed",
                }
            }
        }
    }
    BlockVerdict::Valid
}

/// Corrupt one byte inside a kernel's wire (last byte of its signature blob).
fn tamper_kernel(wire: &mut Vec<u8>) {
    let n = wire.len();
    wire[n - 1] ^= 0x01;
}

fn main() {
    println!("Tari PQ lab - integration: mixed-era block validation, L1 + L2\n");

    // ---- trusted keys of the migration era (ECC + PQ coexist) ----
    let mut rng = rand::rng();
    let (_ecc_sk, pk_ecc) = RistrettoPublicKey::random_keypair(&mut rng);
    let fsk = falcon_secret();
    let pk_falcon: PqPubKey = fsk.public(); // era key: one PQ verifier for the demo
    let msg_l2 = b"ootle-transaction-message";

    // ---- compose block: 3 kernels (v1, v2, v3) + 2 txs (mixed auth) ----
    let mut k1 = HybridKernel::new(KernelVersion::LegacyEcc);
    k1.sign_ecc(&_ecc_sk);
    let mut k2 = HybridKernel::new(KernelVersion::HybridDual);
    k2.sign_ecc(&_ecc_sk);
    k2.sign_pq(&fsk);
    let mut k3 = HybridKernel::new(KernelVersion::PurePq);
    k3.sign_pq(&fsk);

    let mk_auth = |rng: &mut _| -> (Sr25519SignatureBytes, RistrettoPublicKeyBytes) {
        let (sk, pk) = RistrettoPublicKey::random_keypair(rng);
        (CTX.sign(&sk, msg_l2), RistrettoPublicKeyBytes::from_bytes(pk.as_bytes()).unwrap())
    };
    let (asig1, apk1) = mk_auth(&mut rng);
    let (asig2, apk2) = mk_auth(&mut rng);

    let tx1 = Tx {
        auth: AuthSet {
            items: vec![
                Authorization::ecc_only(asig1, apk1),
                Authorization::dual(asig1, apk1, fsk.sign(msg_l2)),
            ],
        },
        kernel_wires: vec![(k1.to_wire(), KernelVersion::LegacyEcc)],
    };
    let tx2 = Tx {
        auth: AuthSet {
            items: vec![
                Authorization::pq_only(fsk.sign(msg_l2)),
                Authorization::dual(asig2, apk2, fsk.sign(msg_l2)),
            ],
        },
        kernel_wires: vec![(k3.to_wire(), KernelVersion::PurePq)],
    };

    let honest = Block {
        kernel_wires: vec![
            (k1.to_wire(), KernelVersion::LegacyEcc),
            (k2.to_wire(), KernelVersion::HybridDual),
            (k3.to_wire(), KernelVersion::PurePq),
        ],
        txs: vec![tx1, tx2],
    };

    let mut block = honest.clone();
    let v = validate_block(&block, &pk_ecc, &pk_falcon, msg_l2);
    println!("honest mixed block (2 kernels L1 + 3 kernels carried + 2 txs L2): {v:?}\n");

    // ---- adversarial case 1: tamper EACH kernel era in turn ----
    for i in 0..honest.kernel_wires.len() {
        block = honest.clone();
        tamper_kernel(&mut block.kernel_wires[i].0);
        let v = validate_block(&block, &pk_ecc, &pk_falcon, msg_l2);
        println!("tampered kernel[{i}] ({:?}): {v:?}", honest.kernel_wires[i].1);
    }
    println!();

    // ---- adversarial case 2: tamper L2 auth signatures ----
    block = honest.clone();
    {
        // corrupt via the public API: reconstruct with a flipped byte
        let sig = block.txs[0].auth.items[0].ecc_sig.as_ref().unwrap();
        let mut arr = *sig.as_array();
        arr[63] ^= 0x01;
        block.txs[0].auth.items[0].ecc_sig = Some(Sr25519SignatureBytes::from_array(arr));
    }
    let v = validate_block(&block, &pk_ecc, &pk_falcon, msg_l2);
    println!("tampered tx0 ECC auth: {v:?}");

    block = honest.clone();
    {
        let bytes = &mut block.txs[1].auth.items[0].pq_sig.as_mut().unwrap().bytes;
        let n = bytes.len();
        bytes[n - 1] ^= 0x01;
    }
    let v = validate_block(&block, &pk_ecc, &pk_falcon, msg_l2);
    println!("tampered tx1 PQ auth:  {v:?}\n");

    // ---- adversarial case 3: unknown kernel version byte (upgrade simulation) ----
    block = honest.clone();
    block.kernel_wires.push((
        {
            let mut w = vec![9u8; 60]; // version 9: future/unknown scheme
            w[0] = 9;
            w
        },
        KernelVersion::PurePq,
    ));
    let v = validate_block(&block, &pk_ecc, &pk_falcon, msg_l2);
    println!("unknown kernel version arrives: {v:?}");

    // ---- wire economics across the block ----
    let l1_bytes: usize = honest.kernel_wires.iter().map(|(w, _)| w.len()).sum();
    let l2_bytes: usize = honest
        .txs
        .iter()
        .map(|t| t.auth.items.iter().map(|a| a.wire_len()).sum::<usize>())
        .sum();
    println!("\nblock wire totals (sigs+keys only): L1 kernels {l1_bytes} B | L2 auth {l2_bytes} B");
}

impl Clone for Tx {
    fn clone(&self) -> Self {
        Self {
            auth: AuthSet {
                items: self.auth.items.clone(),
            },
            kernel_wires: self.kernel_wires.clone(),
        }
    }
}

impl Clone for Block {
    fn clone(&self) -> Self {
        Self {
            kernel_wires: self.kernel_wires.clone(),
            txs: self.txs.clone(),
        }
    }
}

// keep unused helpers referenced for future L2-message signing in tests
#[allow(dead_code)]
fn _assert_types() {
    let _ = std::mem::size_of::<RistrettoSecretKey>();
    let _ = std::mem::size_of::<PqSecretKey>();
}
