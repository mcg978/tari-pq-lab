// Experiment 8 demo — L2 auth hybrid (logic lives in the library: tari_pq_lab::auth).
use std::time::Instant;

use tari_crypto::keys::{PublicKey, SecretKey};
use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSecretKey};
use tari_crypto::tari_utilities::ByteArray as _;
use tari_pq_lab::auth::{Authorization, AuthSet, AuthSurface, CTX};
use tari_pq_lab::pq::key::falcon_secret;
use tari_template_lib_types::crypto::{RistrettoPublicKeyBytes, Sr25519SignatureBytes};

const MSG: &[u8] = b"auth-message";

fn ecc_sig_pk(rng: &mut rand::rngs::ThreadRng) -> (Sr25519SignatureBytes, RistrettoPublicKeyBytes) {
    let (sk, pk) = RistrettoPublicKey::random_keypair(rng);
    let sig = CTX.sign(&sk, MSG);
    let pk_bytes = RistrettoPublicKeyBytes::from_bytes(pk.as_bytes()).expect("pk bytes");
    (sig, pk_bytes)
}

fn main() {
    println!("Tari PQ lab - experiment 8: L2 auth-signature hybrid (library-backed)\n");

    let mut rng = rand::rng();
    let (esig, epkb) = ecc_sig_pk(&mut rng);
    let fsk = falcon_secret();
    let fpk = fsk.public();
    let fsig = fsk.sign(MSG);

    let v1 = Authorization::ecc_only(esig, epkb);
    let v2 = Authorization::dual(esig, epkb, fsig.clone());
    let v3 = Authorization::pq_only(fsig.clone());
    println!("v1 EccOnly wire: {:>4} B", v1.wire_len());
    println!("v2 Dual    wire: {:>4} B  (Falcon-512)", v2.wire_len());
    println!("v3 PqOnly  wire: {:>4} B  (Falcon-512)", v3.wire_len());
    println!();

    let mixed = AuthSet {
        items: vec![
            Authorization::ecc_only(esig, epkb),
            Authorization::dual(esig, epkb, fsig.clone()),
            Authorization::pq_only(fsig.clone()),
        ],
    };
    println!(
        "mixed v1+v2+v3 set, ECC batch + PQ serial: {:?}",
        mixed.verify_hybrid(AuthSurface::Transaction, MSG, &fpk)
    );
    println!();

    // cap-scale timing: 64 auths of each leg
    const N: usize = 64;
    let v1_set: Vec<Authorization> = (0..N)
        .map(|_| {
            let (s, p) = ecc_sig_pk(&mut rng);
            Authorization::ecc_only(s, p)
        })
        .collect();
    let s1 = AuthSet { items: v1_set };
    let start = Instant::now();
    let ok1 = s1.verify_ecc_batch(AuthSurface::Transaction, MSG);
    println!(
        "batch-verify {N} ECC auths (v1 fold):        {:>7.2} ms  ({ok1})",
        start.elapsed().as_secs_f64() * 1e3
    );

    let pq_sigs: Vec<_> = (0..N).map(|_| fsk.sign(MSG)).collect();
    let start = Instant::now();
    let ok_pq = pq_sigs.iter().all(|s| fpk.verify(s, MSG) == Ok(true));
    println!(
        "verify {N} Falcon auths (v2 PQ leg, serial): {:>7.2} ms  ({ok_pq})",
        start.elapsed().as_secs_f64() * 1e3
    );
    println!(
        "\nAt the 1024 cap: ECC folds into one multiscalar mul; PQ cost scales linearly -"
    );
    println!("the cap/metering points must be re-derived when PQ arrives (see docs/EXPERIMENTS.md).");
}
