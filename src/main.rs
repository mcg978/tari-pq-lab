// Tari PQ lab experiment 1: L1 kernel-signature swap size/perf survey.
// Baseline: tari_crypto RistrettoSchnorr (kernel excess_sig today, 32B nonce + 32B scalar).
// Candidates: ML-DSA-65 (FIPS 204 finalized, pure Rust) and Falcon-512 (PQClean C implementation).

use std::time::Instant;

use hybrid_array::typenum::Unsigned;
use tari_crypto::keys::PublicKey;
use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSchnorr};
use tari_utilities::hex::Hex;

const MSG: &[u8] = b"tari-pq-lab-kernel-challenge-32B-domain-hash";

fn bench<F: FnMut()>(label: &str, iters: usize, mut f: F) -> f64 {
    f(); // warm-up
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let us = start.elapsed().as_secs_f64() * 1e6 / iters as f64;
    println!("  {label:<24} {us:>9.1} us/op  ({iters} iters)");
    us
}

fn tari_baseline() {
    println!("== Tari baseline: RistrettoSchnorr (kernel excess_sig today) ==");
    let mut rng = rand::rng();
    let (sk, pk) = RistrettoPublicKey::random_keypair(&mut rng);
    let sig = RistrettoSchnorr::sign(&sk, [0u8; 32], &mut rng).expect("sign");
    assert!(sig.verify(&pk, [0u8; 32]), "baseline must verify");
    // wire: compressed pk 32 B; sig = nonce(32) + scalar(32) = 64 B, hex-serialized
    let pk_hex = pk.to_hex().unwrap();
    let sig_hex = format!(
        "{}{}",
        sig.get_public_nonce().to_hex().unwrap(),
        sig.get_signature().to_hex().unwrap()
    );
    println!("  pk bytes: {} | sig bytes: {}", pk_hex.len() / 2, sig_hex.len() / 2);
    bench("sign", 200, || {
        let _ = RistrettoSchnorr::sign(&sk, [0u8; 32], &mut rng).unwrap();
    });
    bench("verify", 200, || {
        assert!(sig.verify(&pk, [0u8; 32]));
    });
}

fn mldsa65() {
    println!("== Candidate: ML-DSA-65 (FIPS 204 finalized, pure Rust) ==");
    use ml_dsa::{
        Generate, KeyExport, KeySizeUser, Keypair, MlDsa65, Signature, SignatureEncoding, Signer,
        SigningKey, Verifier, VerifyingKey,
    };

    let mut rng = rand::rng();
    let sk = SigningKey::<MlDsa65>::try_generate_from_rng(&mut rng).expect("keygen");
    let vk: VerifyingKey<MlDsa65> = sk.verifying_key();
    let _seed_proof: ml_dsa::Seed = sk.to_bytes(); // seed-only export available
    let vk_len = <VerifyingKey<MlDsa65> as KeySizeUser>::KeySize::USIZE;
    let sk_len = <SigningKey<MlDsa65> as KeySizeUser>::KeySize::USIZE; // seed, 32 B
    println!("  vk bytes: {vk_len} | sk (seed) bytes: {sk_len}");

    let sig: Signature<MlDsa65> = sk.sign(MSG);
    let sig_len = sig.to_bytes().as_slice().len();
    println!("  sig bytes: {sig_len}");
    assert!(vk.verify(MSG, &sig).is_ok(), "mldsa verify");
    println!("  verify: true");

    bench("sign", 50, || {
        let _ = sk.sign(MSG);
    });
    bench("verify", 50, || {
        assert!(vk.verify(MSG, &sig).is_ok());
    });
}

fn falcon512() {
    println!("== Candidate: Falcon-512 (PQClean C implementation) ==");
    use pqcrypto_falcon::falcon512::{detached_sign, keypair, verify_detached_signature};
    use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};

    let (pk, sk) = keypair();
    println!("  pk bytes: {} | sk bytes: {}", pk.as_bytes().len(), sk.as_bytes().len());

    let sig = detached_sign(MSG, &sk);
    println!("  sig bytes: {}", sig.as_bytes().len());
    verify_detached_signature(&sig, MSG, &pk).expect("falcon verify");
    println!("  verify: true");

    bench("sign", 50, || {
        let _ = detached_sign(MSG, &sk);
    });
    bench("verify", 50, || {
        verify_detached_signature(&sig, MSG, &pk).unwrap();
    });
}

fn main() {
    println!("Tari PQ lab - experiment 1: L1 kernel signature survey\n");
    tari_baseline();
    println!();
    mldsa65();
    println!();
    falcon512();
    println!();
    println!("Persistent-ledger math (cut-through keeps ~1 kernel per tx):");
    println!("  today excess_sig = 64 B -> Falcon-512 ~660 B (~10x) / ML-DSA-65 ~3309 B (~52x)");
}
