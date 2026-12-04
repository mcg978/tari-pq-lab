// Tari PQ lab experiment 2-4:
// 2. Full transaction size model (ECC today vs PQ swaps) in grams and raw bytes.
// 3. N-kernel block scaling with PQ signatures.
// 4. Measured Bulletproofs+ proof size/perf on this host (commitment layer baseline).

use std::time::Instant;

use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSecretKey};

// Weight model constants transcribed from tari source (base_layer/.../weight.rs, consensus_constants.rs)
const KERNEL_W: u64 = 10;
const INPUT_W: u64 = 8;
const OUTPUT_W: u64 = 53;
const FEAT_SCRIPT_B_PER_G: u64 = 16;
const MAINNET_MAX_WEIGHT: u64 = 90_000;
const MAX_BLOCK_BODY_BYTES: usize = 7 * 1024 * 1024;

// Measured wire sizes (exp 1, this host)
const ECC_SIG: usize = 64; // Ristretto Schnorr (nonce 32 + scalar 32)
const ECC_PK: usize = 32;
const FALCON_SIG: usize = 653;
const FALCON_PK: usize = 897;
const MLDSA_SIG: usize = 3309;
const MLDSA_PK: usize = 1952;

// Source-derived: input script_signature = ComAndPubSig = pk(32)+nonce(32)+scalar(32) = 96 B
const ECC_INPUT_SCRIPT_SIG: usize = 96;
// Output fixed fields (commitment 32 rangeproof-hash etc.) estimated from wire layout:
// commitment 32 + encrypted_data ~81 (52+25+4) + proof offset/header ~3-4 (charged separately)
const OUTPUT_FIXED_ECC: usize = 32 + 81;

fn grams(nk: usize, ni: usize, no: usize, feat_script_bytes: usize) -> u64 {
    KERNEL_W * nk as u64
        + INPUT_W * ni as u64
        + OUTPUT_W * no as u64
        + feat_script_bytes as u64 / FEAT_SCRIPT_B_PER_G
}

/// Full 1-input/2-output tx serialized body size.
/// Inputs: prev_output(32+32+4) + script_sig bytes + features(1+..~16).
/// Outputs: features+script+covenant+encrypted_data (weight-charged part) + commitment + range proof.
fn tx_bytes(scheme_sig: usize, scheme_pk: usize, bp_size: usize, n_in: usize, n_out: usize) -> usize {
    // kernel: features 1 + fee 8 + lock 8 + excess 32 + excess_sig(scheme) + burn none
    let kernel = 1 + 8 + 8 + 32 + scheme_sig;
    // input: outpoint (hash 32 + index 4) + script_sig (ComAndPub -> scheme pk + nonce + scalar)
    //          + features ~4 + script ~1 + covenant 1 + encrypted_data 81
    let input = 32 + 4 + (scheme_pk + ECC_SIG) + 4 + 1 + 1 + 81;
    // output: features ~16 + script ~7 + covenant 1 + payment_id 26
    //          + commitment 32 + rangeproof bp_size
    let output = 16 + 7 + 1 + 26 + 32 + bp_size;
    kernel + n_in * input + n_out * output
}

fn report(label: &str, bp: usize, sig: usize, pk: usize) {
    let g = grams(1, 1, 2, 47); // features+script bytes ~47 (unchanged by PQ! crypto not charged)
    let b = tx_bytes(sig, pk, bp, 1, 2);
    println!("{label:<22} grams={g:>3} (budget {MAINNET_MAX_WEIGHT}) | bytes={b:>5} B");
}

fn main() {
    println!("Tari PQ lab - experiments 2-4: tx size model + BP+ measurement\n");

    // ---- Experiment 4: measure Bulletproofs+ on this host ----
    println!("== Exp 4: Bulletproofs+ (64-bit, single) ==");
    let bp = measure_bulletproofs();
    println!("  BP+ proof bytes (64-bit, agg=1): {bp:?}\n");

    let bp_size = bp.unwrap_or(672); // fallback from typical 64-bit single proof

    // ---- Experiment 2: full tx model ----
    println!("== Exp 2: 1-in/2-out full tx body (body bytes only, headers/markel extra) ==");
    report("ECC today", bp_size, ECC_SIG, ECC_PK);
    report("Falcon-512", bp_size, FALCON_SIG, FALCON_PK);
    report("ML-DSA-65", bp_size, MLDSA_SIG, MLDSA_PK);
    println!(
        "  note: grams budget unchanged (crypto bytes invisible to weight model)\n\
          range proof dominates tx size today: 1 BP+ = ~{bp_size} B vs kernel sig 64 B"
    );
    println!();

    // ---- Experiment 3: block scaling ----
    println!("== Exp 3: kernels per 7 MiB block body (kernel-only bodies) ==");
    let k_ecc = MAX_BLOCK_BODY_BYTES / (49 + ECC_SIG);
    let k_fal = MAX_BLOCK_BODY_BYTES / (49 + FALCON_SIG);
    let k_ml = MAX_BLOCK_BODY_BYTES / (49 + MLDSA_SIG);
    println!("  ECC: {k_ecc} | Falcon-512: {k_fal} | ML-DSA-65: {k_ml}");
    println!();

    println!("== Weight-model blind spot check ==");
    println!(
        "  ML-DSA-65 excess_sig alone adds {} B/kernel; grams charge stays 10 g/kernel",
        MLDSA_SIG - ECC_SIG
    );
    println!(
        "  => weight model MUST gain a crypto-bytes term before any PQ activation"
    );
}

fn measure_bulletproofs() -> Result<usize, String> {
    use tari_crypto::commitment::HomomorphicCommitmentFactory;
    use tari_crypto::extended_range_proof::ExtendedRangeProofService;
    use tari_crypto::keys::SecretKey;
    use tari_crypto::range_proof::RangeProofService;
    use tari_crypto::ristretto::bulletproofs_plus::BulletproofsPlusService;
    use tari_crypto::ristretto::pedersen::extended_commitment_factory::ExtendedPedersenCommitmentFactory;
    use tari_crypto::ristretto::RistrettoSecretKey;

    const BIT_LENGTH: usize = 64;
    const AGG: usize = 1;
    // mirrors the crate's own test flow (test_construct_verify_simple_proof_with_recovery)
    let factory = ExtendedPedersenCommitmentFactory::default();
    let service = BulletproofsPlusService::init(BIT_LENGTH, AGG, factory.clone())
        .map_err(|e| e.to_string())?;

    let mut rng = rand::rng();
    let mask = RistrettoSecretKey::random(&mut rng);
    let seed_nonce = RistrettoSecretKey::random(&mut rng);
    let value: u64 = 4_567_890;

    let commitment = factory.commit_value(&mask, value);

    let start = Instant::now();
    let proof = service
        .construct_proof_with_recovery_seed_nonce(&mask, value, &seed_nonce)
        .map_err(|e| e.to_string())?;
    println!(
        "  construct (first call)        {:>9.1} us",
        start.elapsed().as_secs_f64() * 1e6
    );
    let size = proof.len();

    // owner-side rewind: seed nonce must recover the exact mask
    let recovered = service
        .recover_mask(&proof, &commitment, &seed_nonce)
        .map_err(|e| e.to_string())?;
    assert_eq!(mask, recovered, "rewind failed");

    let start = Instant::now();
    assert!(service.verify(&proof, &commitment), "bp+ verify failed");
    println!("  verify ok: true               {:>9.1} us", start.elapsed().as_secs_f64() * 1e6);
    Ok(size)
}
