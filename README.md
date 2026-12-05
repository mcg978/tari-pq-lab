# tari-pq-lab

Post-quantum signature experiments for the Tari base layer (L1). Every number in
this repository is **measured from running code** on the documented host, not from
papers. The goal: quantify what a PQ migration of Tari's kernel/transaction format
actually costs in bytes and CPU, and prototype the migration mechanics.

## Contents

| Binary | Experiment | Result |
|---|---|---|
| `src/main.rs` (exp 1) | Kernel signature survey: Tari Ristretto Schnorr vs ML-DSA-65 vs Falcon-512 — sizes + sign/verify timing | Falcon-512 verify (56 µs) is FASTER than Tari's current Schnorr verify (140 µs); sizes: 64 B → 653 B (Falcon) / 3309 B (ML-DSA-65) |
| `src/bin/size_model.rs` (exp 2–4) | Full 1-in/2-out tx body model (grams + raw bytes); measured Bulletproofs+ baseline | BP+ proof = 577 B; tx body 1650 B (ECC) → 3104 B (Falcon) → 6815 B (ML-DSA-65); **the grams weight model charges zero crypto bytes — a consensus-critical blind spot for any PQ activation** |
| `src/bin/hybrid_kernel.rs` (exp 7) | Dual-sign versioned kernel prototype (v1 ECC / v2 dual-mandatory AND-mode / v3 PQ-only), bytes-only verify path, scheme-prefix registry | 8/8 tests pass; hybrid wire cost = exactly one PQ sig per kernel (+656 B Falcon / +3312 B ML-DSA) |

Full lab record with caveats and per-experiment notes: [`docs/EXPERIMENTS.md`](docs/EXPERIMENTS.md).

For readers coming from the community post, two entry points:

* [`docs/FORK_CHANGES.md`](docs/FORK_CHANGES.md) — what the two implementation commits
  (`mcg978/tari` f3cd0c394, `mcg978/tari-ootle` 890752e) change and the reasoning
  behind every design decision.
* [`docs/RFC-0206_PostQuantumSignatureRegistry.md`](docs/RFC-0206_PostQuantumSignatureRegistry.md) —
  the draft TIP (P-TIP-RFC-MT-0206): versioned signature-scheme registry + migration path.

## Headline findings

1. **Node-side PQ cost is a size problem, not a CPU problem.** Falcon-512 signature
   verification is faster than the ECC baseline it would replace.
2. **Cut-through makes Tari unusually PQ-friendly.** Spent inputs are pruned, so the
   durable growth driver is one kernel signature per transaction.
3. **The fee/weight model cannot see signature bytes** (kernel 10 g, output 53 g,
   features+scripts 16 B/g — crypto excluded). Under PQ it must gain a crypto-bytes
   term driven by a scheme registry, or fees stop pricing the real payload.
4. **Schnorr public nonces are curve points, not scalars** — a wire-format spec must
   say so explicitly; a scalar round-trip rejects ~94% of random 32-byte values.
5. Versioned kernel (v1 → v2 dual → v3 PQ-only) + 1-byte scheme prefix + length-prefixed
   signature blob gives scheme agility without consensus wire rewrites.

## Running

```bash
cargo run --release                 # exp 1: signature survey
cargo run --release --bin size_model       # exp 2-4: tx model + Bulletproofs+
cargo run --release --bin hybrid_kernel    # exp 7: hybrid kernel demo
cargo test  --release --bin hybrid_kernel  # hybrid kernel tests (8)
```

Upstream source under study: [`tari-project/tari`](https://github.com/tari-project/tari),
[`tari-project/tari_crypto`](https://github.com/tari-project/tari_crypto).

## Status / roadmap

- [x] Kernel-signature size & perf survey (exp 1)
- [x] Full-tx wire model (grams vs bytes) (exp 2-3)
- [x] Bulletproofs+ baseline measurement (exp 4)
- [x] Dual-sign hybrid kernel prototype + tests (exp 7)
- [x] PQ commitment survey (BDLOP-class; interim switch-commitment recommendation + LaZer maturity watch) (exp 5)
- [x] L2 (Ootle) crypto-surface recon (exp 6)
- [x] L2 auth-signature hybrid on the real Ootle sr25519 crate (exp 8)
- [x] Mixed-era block integration test, L1 + L2 (exp 9)
- [x] L1 fee-model crypto-bytes term (pq-migration branch, commit 2404203f5, 856 tests green)
- [x] Publication (tari-pq-lab live; pq-migration branch on main Tari fork pushed)

Reference implementations studied for registry/activation design: a production
5-scheme registry (1-byte prefix 0x07–0x0B, tx-size helpers, height-gated activation)
in the TideCoin source tree, and round-3 Dilithium3 in another live chain
(deliberately wire-incompatible with FIPS-204 ML-DSA — a variant-pinning caution).

*Measured on: Fedora fc44, rustc 1.100.0, release profile. Sizes are spec-exact;
timings are host-relative ratios.*
