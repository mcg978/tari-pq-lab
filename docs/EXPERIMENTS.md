# Tari PQ Lab — EXPERIMENTS.md

Project: hands-on PQ experimentation against Tari source (cloned under this dir).
Rule: measured from running code, never from papers. Coin references stay out of code.

## Repos under study
- `tari/` — L1 (base_layer). Kernel: `base_layer/transaction_components/src/transaction_components/transaction_kernel.rs`
  - `TransactionKernel { version, features, fee, lock_height, excess: CompressedCommitment, excess_sig: CompressedSignature, burn_commitment }`
  - `excess_sig` is the L1 kernel signature surface. Compressed pubkeys = 32 B (Ristretto255).
- `tari_crypto/` v0.24.1 — ALL-ECC primitives: Ristretto Schnorr, Pedersen, Bulletproofs+.
  Zero PQ content (grep-verified — no dilithium/falcon/kyber/ml_dsa/sphincs hits in either repo).
- `tari_ootle/` — L2 (separate from L1; not yet touched).

## Experiment 1 — kernel signature survey (measured, this host)
Host: Fedora fc44, rustc 1.100.0 release build, `tari_pq_lab/src/main.rs` (`cargo run --release`).
All schemes sign the same 44-byte challenge and self-verify in-process. Iterations 200 (baseline) / 50 (PQ).

| Scheme | pk B | sk B | sig B | sign µs | verify µs | notes |
|---|---|---|---|---|---|---|
| RistrettoSchnorr (Tari L1 today) | 32 | 32 | 64 | 185.8 | 139.6 | dalek 5.0, compressed |
| ML-DSA-65 (FIPS 204 final, pure Rust `ml-dsa` 0.1.2) | 1952 | 32 (seed) | 3309 | 2238.7 | 153.6 | seed-only export exists (`KeyExport::to_bytes` → 32 B seed) |
| Falcon-512 (PQClean C `pqcrypto-falcon` 0.4.1) | 897 | 1281 | 653 | 250.5 | 56.4 | variable sig ~653 B here |

### Key findings
1. **Falcon-512 verify (56 µs) is FASTER than Tari's current Schnorr verify (140 µs)**; its sign (250 µs) is only ~1.35x Schnorr's. The "PQ is always much slower" intuition fails on the verify path — consensus nodes would pay nothing extra per kernel verification.
2. **ML-DSA-65 sign is the pain point (2.24 ms ≈ 12x Schnorr)** — wallet-side cost. Its verify (154 µs) is still Schnorr-class. If node cost dominates the design, size is the only ML-DSA penalty on the verify path.
3. **Persistent-ledger math:** cut-through prunes spent inputs, ~1 kernel persists per tx → kernel sig dominates durable growth: 64 B → 653 B (Falcon, ~10x) or 3309 B (ML-DSA-65, ~52x). Falcon-512's 1-byte scheme prefix (TideCoin pattern) ≈ 654 B effective.
4. ml-dsa 0.1.2 = RustCrypto crypto-common 0.2 unified API: `Generate::try_generate_from_rng`, `Keypair::verifying_key`, `Signer/Verifier` with `verify(msg, sig)` order; sig encode via `SignatureEncoding". Crate APIs drift fast — read vendored sources in ~/.cargo/registry before writing code.
5. pqcrypto-falcon 0.4.1: `keypair()` (no rng arg), `detached_sign(msg, sk)`, `verify_detached_signature(sig, msg, pk)` — argument order matters, compiler caught it.

## Caveats
- Timing = this host, release build, small iters; treat ratios as indicative, sizes as exact (spec-fixed).
- Falcon signing uses FP emulation in PQClean build; FPU-native builds differ.
- Experiment covers the kernel surface only. NOT yet covered: input script-signature path (runs Tari script VM, many-but-small sigs), metadata/offset signature split, Bulletproofs+ size, B14 balance proof, L2 (Ootle) surfaces, PQ commitment candidates.

## Experiment 2-4 — tx size model + BP+ measurement (measured + source-derived, this host)

### Exp 4: Bulletproofs+ baseline (64-bit, single, agg=1)
- proof size: **577 B**
- construct: 24.5 ms (first call) | verify: 2.84 ms | rewind (mask recovery): verified working
- Note: BP+ verify (2.8 ms) is ~20x a kernel Schnorr verify (0.14 ms) — range proofs, not sigs, are the dominant verifier cost on Tari today. Falcon-512 sig verify (56 µs) is 50x cheaper than BP+ verify.

### Exp 2: full 1-in/2-out tx body model (grams + raw bytes)
Wire layout derived from tari source types (kernel 49 B + sig; input 32+4+script_sig+~87; output ~50+commitment 32+BP+ 577).

| Scheme | grams | body bytes | delta |
|---|---|---|---|
| ECC today | 126 | 1650 B | — |
| Falcon-512 | 126 | 3104 B | +88% |
| ML-DSA-65 | 126 | 6815 B | +313% |

- Range proof dominates today's tx: 577/1650 B ≈ 35%. Under PQ, signatures become the dominant payload.
- **grams budget identical for all three schemes: the weight model (10/8/53 g + features_and_scripts/16) charges ZERO crypto bytes** — `get_features_and_scripts_size()` counts features+script+covenant+payment_id only.

### Exp 3: kernel slots per 7 MiB block body (kernel-only pathological case)
ECC 64,956 | Falcon-512 10,455 (6.2x loss) | ML-DSA-65 2,185 (29.7x loss).
Real mixed blocks lose much less (kernels are a minor share), but all-kernel aggregation limits drop hard.

### CONSENSUS-CRITICAL FINDING
The fee/weight model cannot see PQ signature bytes: an ML-DSA-65 kernel adds 3245 B yet still costs 10 g.
Under PQ the grams budget would stop binding (body-bytes cap binds first) and fees would not price the real payload.
=> Before ANY PQ activation, the weight model needs a crypto-bytes term (per-scheme, from a scheme registry), or fee economics break.

Caveats: body model excludes block header/markle/coinbase; BP+ construct includes generator init amortization effects; sizes exact from specs, timings host-relative.

## Experiment 7 — dual-sign hybrid kernel prototype (DONE, code + 8/8 tests)

Code: `tari_pq_lab/src/bin/hybrid_kernel.rs` (unit-tested, bytes-only verify path).
Versioned kernel: v1 LegacyEcc | v2 HybridDual (AND mode) | v3 PurePq.
Wire: version(1)+features(1)+fee(8)+lock(8)+excess(32) | ECC nonce(32 point)+scalar(32) | PQ scheme-prefix(1)+len(2)+sig.

| Kernel | wire B | verify |
|---|---|---|
| v1 LegacyEcc | 114 | pass |
| v2 Hybrid+Falcon-512 | 770 | pass (roundtrip) |
| v3 PurePq Falcon-512 | 709 | pass (roundtrip) |
| v2 Hybrid+ML-DSA-65 | 3426 | pass (roundtrip) |
| v3 PurePq ML-DSA-65 | 3362 | pass (roundtrip) |

Tests cover: roundtrip all versions, AND-mode enforcement (either sig missing fails),
tampered PQ sig fails, wrong ECC key fails, cross-kernel PQ replay fails,
unknown scheme prefix rejected, truncated wire rejected.

### Design lessons (consensus-relevant)
1. **Nonce is a POINT, not a scalar.** Wire roundtrip of Schnorr public_nonce through
   `SecretKey::from_hex` fails - random 32-byte values exceed the field order; ~94% reject.
   Must decode as `PublicKey` (compressed point). A wire-format spec for kernels MUST state this.
2. Scheme-prefix + length-prefixed PQ sig blob = future agility: adding Falcon-1024/ML-DSA-87
   is a prefix registration, not a wire rewrite.
3. Challenge = version||features||fee||lock||excess (blake2s in lab; production = domain-separated
   consensus hasher). Signature covers everything mutable in the kernel.
4. Hybrid wire overhead vs v1: +656 B (Falcon) / +3312 B (ML-DSA) - exactly the PQ sig cost,
   confirming the migration window price per kernel from exp 2-3.

## Next experiments (queue)
5. Survey PQ commitment candidates (BDLOP et al.) — sizes/homomorphism only, paper-level, no implementation.
6. L2/Ootle crypto surface recon (separate repo).
