// Experiment 7 demo — dual-sign hybrid kernel (logic lives in the library: tari_pq_lab::kernel).
use tari_pq_lab::kernel::{HybridKernel, KernelVersion};
use tari_pq_lab::pq::key::{falcon_secret, mldsa_secret};
use tari_crypto::keys::PublicKey;
use tari_crypto::ristretto::RistrettoPublicKey;

fn main() {
    println!("Tari PQ lab - experiment 7: dual-sign hybrid kernel prototype\n");

    let mut rng = rand::rng();
    let (sk, pk) = RistrettoPublicKey::random_keypair(&mut rng);
    let dummy_pq = mldsa_secret().public();

    let mut v1 = HybridKernel::new(KernelVersion::LegacyEcc);
    v1.sign_ecc(&sk);
    println!(
        "v1 LegacyEcc                 | wire {:>4} B | verify {:?}",
        v1.wire_len(),
        v1.verify(&pk, &dummy_pq).unwrap_or(false)
    );

    for (name, fsk) in [
        ("Falcon-512", falcon_secret()),
        ("ML-DSA-65", mldsa_secret()),
    ] {
        let fpk = fsk.public();
        let mut v2 = HybridKernel::new(KernelVersion::HybridDual);
        v2.sign_ecc(&sk);
        v2.sign_pq(&fsk);
        let wire = v2.to_wire();
        let k2 = HybridKernel::from_wire(&wire).expect("parse");
        println!(
            "v2 HybridDual + {:<9}  | wire {:>4} B | verify {:?} (roundtrip)",
            name,
            v2.wire_len(),
            k2.verify(&pk, &fpk).unwrap_or(false)
        );

        let mut v3 = HybridKernel::new(KernelVersion::PurePq);
        v3.sign_pq(&fsk);
        let wire3 = v3.to_wire();
        let k3 = HybridKernel::from_wire(&wire3).expect("parse");
        println!(
            "v3 PurePq       {:<9}  | wire {:>4} B | verify {:?} (roundtrip)",
            name,
            v3.wire_len(),
            k3.verify(&pk, &fpk).unwrap_or(false)
        );
    }

    println!("\nMigration path: v1 (today) -> v2 dual mandatory at height A (AND mode) ->");
    println!("v3 at sunset height B (PQ only; ECC sig dropped from wire).");
}
