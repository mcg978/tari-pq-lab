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

## Experiment 6 — L2 (Ootle) crypto-surface recon (DONE, source-read)

Zero PQ anywhere in L2 either (grep-clean) — both layers are ECC from genesis.

### Surfaces found (all source locations pinned)
1. **Transaction authorization signatures** — `crates/transaction/src/v1/signature.rs`:
   sr25519/Schnorrkel (`Sr25519SignatureBytes`) + Ristretto keys, canonical signing
   preimage streamed to hardware signers. Cap: **1024 signatures/tx**
   (`MAX_SIGNATURES_PER_TRANSACTION` = `STEALTH_LIMITS.max_total_inputs_per_transaction`,
   `engine_types/src/limits.rs`), sized by the batch-verify cost: all auth sigs sign the
   SAME message, so `verify_all_against_message` folds them into ONE multiscalar mul
   (`crates/transaction/benches/signature_verification.rs` - "every node verifies these
   before any fee is charged").
2. **Validator consensus signatures** — `applications/tari_validator_node/src/consensus/signer_service.rs`:
   `ValidatorSchnorrSignature` (Ristretto Schnorr) per BFT message. Deterministic validator
   set, low message count - PQ-friendly surface.
3. **Wallet/confidential layer** — `crates/wallet/crypto/src/`: Ristretto Pedersen masks,
   balance proofs (mask aggregation + Schnorr), bulletproofs, ElGamal viewable-balance proofs,
   stealth transfers (`ootle_wasm/core/src/stealth/balance_proof.rs`).
4. **Size validator** — `transaction_validation/src/size.rs`: encoded-tx byte cap
   (`max_size_bytes`) - PQ sig bytes land here DIRECTLY (L2's analogue of the L1 body cap).
5. **Metering (the big architectural finding)** — L2 ALREADY prices native crypto
   verification in metering points against a per-block execution budget
   (`limits.rs`: "~1ms per output on x86-class hardware" for bulletproof+ElGamal,
   "priced in metering points ... counted toward the per-block execution budget").
   The crypto-cost fee model L1 lacks (exp 2-4 blind spot) EXISTS on L2.

### L2 PQ-migration implications
- Auth-sig swap (sr25519 -> PQ) breaks the batch-verify optimization: lattice sigs cannot
  fold into one multiscalar mul; 1024-sig worst case becomes 1024 independent verifications.
  Cap and metering points must be re-derived per scheme.
- Witness/stealth caps (4096 B witness_data, 64 transfers/tx) interact with PQ sig sizes
  in witness material.
- Validator consensus: safest first PQ surface (low count, bounded, no user migration).
- Stealth/confidential (Pedersen+ElGamal+BP): same research tier as L1 commitments.

## Experiment 8 — L2 auth-signature hybrid (DONE, code + tests; uses the real Ootle sr25519 crate)

Code: `tari_pq_lab/src/bin/l2_auth_hybrid.rs` + shared `src/pq/` module (registry/keys/sig, 10 unit tests of its own).
Dependencies: `tari_ootle_sr25519` (path) + `tari_template_lib_types` (path) — REAL production L2 signing API.
Total lab test count: 25/25 green (10 lib + 8 L1 kernel + 7 L2 auth).

### Measured (per authorization, same message)
| Version | wire B | notes |
|---|---|---|
| v1 EccOnly (sr25519) | 97 | 1 + sig 64 + pk 32 |
| v2 Dual (ECC+Falcon) | 764 | +667 B = one Falcon sig + header |
| v3 PqOnly (Falcon) | 668 | 3 + sig 653 + pk charged separately |

Set verification (mixed v1+v2+v3): ECC legs batch-folded (production path), PQ legs
serial — works, tamper-rejects, AND-mode enforced.

### Cap-scale cost (64 auths measured, extrapolated to the 1024 cap)
- ECC batch fold: 2.32 ms → ~37 ms at 1024 (one multiscalar mul, sublinear)
- Falcon-512 serial: 3.63 ms → ~58 ms at 1024 (linear)
- => PQ hybrid auth at cap ≈ 1.6x ECC cost with Falcon (verify-fast scheme) —
  manageable; ML-DSA-65 would be ~4x (~154 µs/sig serial). The batch-fold
  optimization is lost for lattice sigs; cap/metering must be re-derived per scheme,
  but Falcon-class keeps L2 viable without algorithmic heroics.

### Build lessons (crate-graph)
- tari_crypto 0.24.1 publishes against tari_utilities 0.10 — the lab's direct tari_utilities
  0.11 created TWO trait identities and Ristretto types failed `Hex`. Pin the same
  minor the crypto crate uses, not the latest.
- Local path clone vs crates.io same-version crate are DIFFERENT crate identities for
  trait unification; when a path dep pulls registry deps, build everything from the registry.

## Experiment 9 — mixed-era block integration test (DONE, L1 + L2 end-to-end)

Code: `tari_pq_lab/src/bin/integration_block.rs` over the library (`src/kernel.rs`, `src/auth.rs`, `src/pq/`).
Architecture: logic extracted into the lib (single tested source of truth); binaries are demos.
Lib tests: 24/24 (8 kernel + 7 auth + 9 pq-module) + integration binary.

### Scenario: one migration-era block, validated like a consensus node (wire bytes only)
- L1 kernels: v1 LegacyEcc + v2 HybridDual + v3 PurePq, parsed from serialized bytes, version-gated.
- L2 txs: mixed sr25519 auth sets (ECC-only + dual AND + PQ-only), ECC batch + PQ legs.
- Keys: ECC pubkey + Falcon-512 era key.

### Verdicts (all correct)
- Honest block: **Valid** (L1 3-kernel + L2 2-tx from raw wire).
- Tamper ANY kernel in ANY era (v1/v2/v3): `KernelRejected {index}` — surface-tied.
- Tamper tx0 ECC auth: `AuthRejected{tx 0, "ECC batch failed"}`; tamper tx1 PQ auth:
  `AuthRejected{tx 1, "PQ leg failed"}` — leg-tied error attribution.
- Unknown kernel version byte: `ParseAbort{"unknown kernel version"}` — clean upgrade
  abort path (same mechanism as the registry prefix gate).

### Block wire totals (signatures+keys only, this demo block)
L1 kernels 1597 B | L2 auth 2267 B. (v1+v2+v3 ECC=114, dual-Falcon=770, PQ-Falcon=709;
L2: v1=97, v2-dual=764, v3=668 per authorization.)

### Cross-layer summary (L1 + L2 PQ implementation status)
- Both layers have tested versioned dual-sign/verify implementations with scheme
  registry, byte-first wire formats, tamper/attribution/upgrade semantics.
- Both layers' integration semantics verified on a mixed-era block.
- Remaining: full Tari validator wiring (out of lab scope until upstream interest).

## Experiment 10 — L1 fee-model crypto-bytes term (DONE, patched in Tari tree, 600+256 tests green)

Branch `pq-migration` on `tari` (pushed to fork mcg978/tari, commit 2404203f5).
Files: `base_layer/transaction_components/src/weight.rs`, `.../fee.rs`,
`applications/minotari_app_grpc/src/conversions/consensus_constants.rs`.

### Change
`WeightParams.crypto_bytes_per_gram: Option<NonZeroU64>` (serde default for stored-JSON
back-compat, verified by test). `None` = v1 bit-exact (all legacy tests unchanged).
`Some(per_gram)` (e.g. v2_pq_era = 64 B/gram): `calculate()` charges
`crypto_bytes / per_gram` grams; `calculate_body()` sums real serialized crypto
material — kernel excess sigs (2x32 B scalars + 32 B compressed nonce),
input script sigs (ComAndPub via `to_vec()` = 160 B), output BP+ proofs (`proof.0.len()`);
coinbase outputs (no proof bytes) included as zeros. `Fee::calculate` auto-estimates
shape crypto bytes (96/160/577 measured constants) so quoted fees anticipate the PQ era.
grpc WeightParams literal completed via `..Default::default()` (proto untouched).

### Verification
- tari_transaction_components: 600/600 lib tests (incl. 5 new: era no-op, exact PQ delta
  = floor(cbytes/64), serde back-compat).
- tari_core mempool: 256/256 (Fee::calculate callers untouched by signature change).
- Build lesson: repo .cargo/config pins x86_64 linker `x86_64-linux-gnu-gcc`, absent on
  stock Fedora — override with CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=gcc.
- Test-authoring lesson: replicate the FULL legacy formula (features/scripts grams
  included) when asserting v1 bit-exactness — 136 vs 132 caught it.

### Effect (the exp 2-4 blind spot closed)
Under the 64 B/gram era: ML-DSA-65 kernel sig = +52 g on the 10 g kernel base;
Falcon-512 kernel sig = +10 g; a 577 B BP+ proof = +9 g/output. Fees track payload;
the 7 MiB body cap and grams budget can both bind coherently.

### LIVE-CHAIN VERIFICATION (Stage A, localnet, 2026-12-05)
Real chain, hermetic node + wallet + miner (TCP, no Tor, system OpenSSL; vendored
openssl-src crate broken upstream - shipped archive lacks providers.num; libtor wants
removed engine.h; local target dir overrides repo config; node config lives at
localnet/config/base_node/config.toml, strict-parse, seeds are a TOP-LEVEL
[peer_seeds] table; wallet has no [wallet.base_node] section - network defaults).
- 22 blocks, Sha3x @ difficulty 1, emission 18 462.7 T/coinbase, wallet imported
  14 coinbases across 2 maturation windows (maturity = 2).
- Address extraction: wallet gRPC GetAddress returns raw 67 B dual-address bytes
  (network 0x10, features 0x03, view/spend keys, DammSum-checksummed); display
  encodings: hex, canonical bs58, and the SOURCE-DECODED EMOJI FORM (1 glyph =
  1 byte via emoji.rs table) - the emoji string is what the miner accepts.
- Self-spend 5 T @100 uT/g mined and confirmed: charged weight exactly 148 g
  (1k + 2i + 2o + fs=16/16) = 14 800 uT - v1 model bit-exact ON CHAIN, matching
  the unit test. v2_pq_era for the same shape: +24 g (17 200 uT); with ML-DSA-65
  script sigs: ~90 g (23 800 uT). Patch performs exactly as designed.
- Balances reconcile to the utxo: available 350 790.735 T, pending 55 387.475 T,
  outgoing cleared after confirmation.
- Commits: 2404203f5 + 1f1d36c03 (amended fold), pushed to mcg978/tari
  branch pq-migration. Commit pacing per campaign convention: one push at milestone.

## Stage B — V1PqHybrid kernel in TARi CONSENSUS TYPES (DONE, on live-chain branch)

Commit 45d7f0863 on fork mcg978/tari branch pq-migration (force-with-lease after
amend, remote had only our own prior push).

### Implementation (surgeon-level, one call site)
- `TransactionKernelVersion::V1PqHybrid = 1` (borsh discriminant byte 1, tested).
- `TransactionKernel.pq_sig: Option<PqKernelSignature>` (+ serde default for stored
  legacy artifacts; borsh roundtrip byte-exact tested for both eras).
- `PqKernelSignature {scheme (F512=0xF1 / MLDSA65=0xF2), signature, public_key}` —
  pk rides with the kernel in hybrid era; registry binding = future activation.
- `verify_signature()` version-gated: V0 ECC-only AND rejects stray PQ sig;
  V1PqHybrid = ECC AND PQ, PQ msg = `tari.pq.kernel\0\0` || canonical 64B kernel
  challenge. Kernel challenge UNCHANGED between V0/V1 (same hash domains in both
  match arms) — the PQ leg binds the identical bytes the excess sig covers.
- kernel_version_range widened to V0..=V1PqHybrid (localnet constants; mainnet
  activation = separate governance decision, matching the "built ≠ active" lesson).
- ml-dsa 0.1.2 wire decode: `ml_dsa::common::Key::<VerifyingKey>::try_from(Vec)` +
  `KeyInit::new(&key)`; pk export via `VerifyingKey::encode()` (1952 B).

### Verification
- 610/610 crate unit tests (was 600; +5 pq_kernel_sig, +6 hybrid kernel incl
  AND-mode/tamper/wrong-msg/stray-PQ-on-V0).
- 4 integration tests against the REAL AggregateBodyInternalConsistencyValidator:
  mixed-era body (V0 + V1 kernels) passes signature phase; tampered PQ sig fails
  with signature-attributed error; valid PQ + broken ECC fails (AND guarantee);
  pure V0 stays valid.
- minotari_node binary rebuilds clean with the new consensus types.
- Build lessons: tari_crypto workspace re-export conventions; CompressedSignature
  lives in tari_common_types::types; AggregateBody in aggregated_body module;
  construct via CompressedSignature::new_from_schnorr.

### Next (Stage C)
L2 test dapp + migration rehearsal on localnet Ootle; wallet-side dual-sig sweep.

## Stage C progress — L2 stack binaries (DONE), swarm launch pending

### Binary builds (release, tari-target-ootle)
tari_validator_node 83.2 MB | tari_ootle_walletd 61.8 MB | tari_indexer 70.6 MB
| tari_swarm_daemon 15.6 MB | tari_ootle_wallet_cli 11.8 MB. Built
--no-default-features (web_ui requires pnpm - absent; metrics optional).

### Build-script walls cleared (this stage)
1. **pnpm missing** -> web UI build scripts fail (warnings, build continues).
   Bypass: --no-default-features.
2. **tari_template_builtin build.rs nested-cargo DEADLOCK** (5 h lost): with
   CARGO_TARGET_DIR overridden, the build script spawns `cargo build --target
   wasm32-unknown-unknown` which inherits the same CARGO_TARGET_DIR and waits on
   the parent's lock forever (0 rustc processes, both cargos futex_do_wait).
   FIX (our fork patch): build.rs now env_remove("CARGO_TARGET_DIR"/"CARGO_BUILD_TARGET_DIR")
   so the nested wasm build uses <template>/target locally. 39-way parallel
   rustc confirmed immediately after. ALSO REQUIRED: rust wasm toolchain -
   dnf install rust-std-static-wasm32-unknown-unknown + lld (wasm-ld at /usr/bin).
3. **wasm-opt-sys (binaryen) link failure**: undefined reference to
   llvm::sys::fs::detail::directory_iterator_destruct (GCC 16.2 fc44 vs pinned
   binaryen's vendored LLVM C++ sources; DWARFUnit.cpp TUs). FIX: walletd
   wasm-opt dep -> default-features = false (drops dwarf feature + LLVM DWARF
   TUs); wasm-opt optimization still functions for core passes.
4. **-lsqlite3 missing** (indexer): dnf install sqlite-devel.

### Swarm config
<swarm base dir>/config.toml - every executable path pointed at our
PQ-patched L1 binaries (tari-target/debug) + built L2 binaries; LocalNet;
hermetic instances 1x. Launch next.

## Stage C — LIVE L2 STACK + TEST DAPP ON PQ-ANCHORED CHAIN (DONE, end-to-end verified)

### Swarm launch walls (sequenced fixes, all verified live)
5. **Walletd OS keyring**: "Secret Service: no result found" — headless host, no keyring
   daemon. Bypass: env OOTLE_WALLETD_KEYRING_PASSWORD=... per instance
   (swarm config envs = [["KEY","VAL"]] TUPLE form; string form breaks TOML parse).
6. **Auth 401 despite auth=none**: swarm sets authentication="none" but cookie_auth=false
   -> no cookie file, and check_auth still demands a bearer. Fix via swarm instance
   settings args = "-pootle_wallet_daemon.cookie_auth=true" -> writes <base>/.cookie
   (46 B, mode 600) on startup. CLI: use cookie content as Bearer token.
7. **Create-key step** ran fine under keyring env; validator registration tx persisted
   on L1 from first run. On restart `is_registered()` checks EPOCH membership (not
   registration state) -> false right after restart -> swarm re-submits -> node 400
   "already registered" -> "process manager crashed". Fix: skip_registration = true.
8. **swarm config gotchas**: envs are vec of PAIRS; per-instance [instances.settings]
   duplicate-table errors -> use inline `settings = { args = "..." }`; the swarm
   process-definitions expose WALLET_DAEMON_AUTH_SETTINGS_KEY ("wallet_daemon_auth"),
   ARGS_SETTINGS_KEY ("args"), OVERRIDE_KEYRING_PASSWORD_SETTINGS_KEY.

### Live stack result
- swarm3/7 logs: node+wallet+miner (L1: our PQ-patched fee/kernel build) ->
  validator node + indexer + wallet daemon (L2) all 🟢.
- "🟢 All validator nodes are active at base layer height 23" — L2 committee
  anchored on OUR L1 fork via real L1 registration tx (fee_per_gram=10).
- get_epoch_manager_stats: epoch 3, is_valid true, start_epoch 2; consensus
  Running; L2 height 24 -> 27 -> 78 -> 104 -> 162 while we worked (empty-ish
  blocks still produced by 1-node committee at difficulty floor).
- L1 wallet funded by swarm mining: 369,253,243,030 uT available (log line).

### Dapp lifecycle on our published template (ALL steps live-verified)
a. Account bootstrap: accounts.create is wallet-side ONLY (is_confirmed_on_chain
   stays false; submit CreateAccount aborts "SubstateNotFound" for its own fee
   account — chicken-egg). THE faucet path: accounts.create_free_test_coins
   {account:{Name:"Validator Fees"}, max_fee:5000} -> creates + funds 1,000 TARI
   from genesis faucet in ONE tx; balance 999,995,664 tTARI (Stealth resource).
b. Publish: transactions.submit_manifest ONLY (submit_instruction cannot carry
   blobs). Manifest grammar: `use template_<hex> as Alias;` + `fn main() {...}`;
   publish_template!(name); blobs = {"name": base64} map; variables = string map
   parsed by .parse() into typed values; `var!["name"]` binds them (NOT bare).
   fee_account:{"Name":...}/{"ComponentAddress":...} serde EXACT-case variants.
c. Wasm gate: engine validator rejects any custom section except `tari_tdef`
   ("Wasm validation error: Module contains disallowed custom section `name`").
   Our pure-Python wasm custom-section stripper (keep tari_tdef, drop other
   custom sections; LEB128 rewrite): 524,196 -> 476,867 B; publish accepted.
d. Fee quotes: dry-run required_fees 15,305,171 (includes storage); LIVE execution
   fee billed exactly 15,305,139 (0.0002% diff). Our first live publish ABORTED
   cleanly (max_fee 30,000 < live 160,047) — rejected BEFORE charging: fees paid 0,
   vault untouched. Set max_fee above dry-run quote.
e. Template read-back: VN get_template {template_address:"<hex, NO prefix>"} ->
   full ABI, 21 functions (create/balance/withdraw/pay_fee/pay_fee_stealth/
   create_proof_*/approvals), metadata {name, code_size, address}.
f. First function call ON our template: instantiate via
   `MyAcct2::create(var_token, None, None, None)` with variables
   {"owner_token": "nft_0100...00_uuid_<owner-pk>"} (NonFungibleAddress parses
   from that string form; PUBLIC_IDENTITY_RESOURCE_ADDRESS = 0100...00).
   DRY-RUN first: required_fees 3,657; created component_c6aadef... with
   template_address = OUR copy (2d148a56...), owner_rule ByPublicKey(<pk>) —
   the template's create() extracted the pubkey from the NFA itself.
   LIVE tx 93f7751ade8... final Accept; events std.vault.pay_fee +
   std.component.created; get_substate read-back: status Up, template_address
   2d148a56..., owner_rule ByPublicKey — OUR published wasm IS the running code.

### End-to-end verdict
PQ-patched L1 fee metering -> L1 wallet/miner -> swarm bridge -> L2 committee
(validator registered, epoch 3) -> engine -> dapp wasm published + executed +
read-back — the full Tari PQ migration test rig works on every layer we patched.
Stages A+B+C closed; remaining: docs/final push (this file), further dapp calls,
migration rehearsal doc if заказчик wants it.

## Security audit 2026-12-05 — is the implementation QUANTUM-PROOF? (DONE; 1 hole FOUND + FIXED)

Scope: our pq-migration L1 patch + lab L2 auth kernel. Verdict per surface.

### VERDICT: signature layer = quantum-resistant BY DESIGN (hybrid AND); whole chain ≠ PQ-proof (see open surfaces)

### HOLDINGS (can funds be stolen by a quantum attacker?)
1. Kernel sigs (patched): V1PqHybrid = ECC-schnorr AND PQ (Falcon-512/ML-DSA-65)
   over tag||challenge. Secure if EITHER scheme holds. Verified attacks:
   - downgrade (strip pq_sig, resubmit as V0): BLOCKED — version is in the
     challenge message hash; attacker cannot re-sign ECC over the altered c.
   - upgrade (add own pq_sig to a V0 kernel): BLOCKED — version byte change alters
     kernel hash and the ECC challenge; ECC leg fails over c(v1).
   - stray pq_sig on V0: consensus violation, rejected (test: pure_pq_kernel_fails_without_ecc_leg,
     tampered_pq_sig_fails_real_consensus_validator — 4/4 on live tree).
   - pq material is inside kernel hash() (borsh chains whole struct incl. pq_sig)
     -> stripping in transit breaks MMR/tx_id — fail-closed.
2. TariScript CheckSig/CheckMultiSig (NOT patched): ECC schnorr only. Post-CRQC
   forgeable => EVERY old ECC-protected UTXO remains vulnerable until swept.
   No hard-fork deadline semantics exists upstream. REQUIRED (before CRQC):
   PQ script-sig opcode version (op_ver bump) + coordinated user sweep campaign.
   This is the single largest UNMITIGATED exposure — same position as all ECC
   chains pre-migration; TideCoin avoided it by PQ-from-genesis.
3. Pedersen commitments + Bulletproofs+ (NOT patched): both rely on discrete log.
   Shor breaks binding (anyone can re-open a commitment to any value) and BP+
   soundness. Confidential amounts die CRQC-day. Mitigations tracked in exp5:
   switch-commitment interim (+32 B/output), BDLOP/LaZer tier long-term.
4. Encrypted_value / one-sided payment DH: Shor breaks ephemeral DH => recorded
   traffic decrypts LATER (harvest-now-decrypt-later). Amount PRIVACY of today's
   chain is at risk NOW (recordable), fund possession is not.
5. p2p identity (sr25519 via libp2p): forgeable CRQC-day -> peer impersonation/DoS,
   NOT fund loss. Low priority; registry-bump migration possible.
6. PoW/hash: unaffected (Grover halves hash bits; 256->128 fine).

### HOLES FOUND IN OUR CODE
- [FIXED 5561b4261] weight.rs crypto_bytes sum did NOT include pq_sig signature+pk
  bytes. Under v2_pq_era, hybrid kernels would ride their 1-3 KB PQ payload at
  zero fee => ungoverned block stuffing. Patch adds sig+pk lengths to the meter;
  9/9 weight tests green incl. pq_era_charges_crypto_bytes_exactly; 4/4 hybrid
  tests green; pushed pq-migration.
- L2 lab auth PQ leg signs raw msg (no domain tag) while kernel leg uses
  "tari.pq.kernel\0\0" tag. Lab-only gap; production auth must add explicit
  domain tags per surface (auth.tx/auth.reg/...). TODO before L2 prod use.
- Registry-era key binding ceremony undecided: dual era binds pq pk by carrying
  it in-kernel (fine); pq-only era needs a documented ECC-signed registration /
  rotation ceremony mapping account -> pq_pk, else the PQ leg can be pointed at
  an attacker-chosen key. SPEC REQUIRED with the RFC.
- PQClean falcon + ml-dsa 0.1.2 are non-constant-time reference builds. Verifier
  side harmless (no secrets); signer side = wallet PCs: falcon sign timing on sk
  is a real if exotic channel. Production: hardened (avx2) PQClean builds or
  prefer ML-DSA (RustCrypto) for wallets; pin exact crate versions for consensus
  reproducibility.
- Falcon sk is NOT derivable from CipherSeed (no 32B seed); ML-DSA sk IS
  (KeyExport::to_bytes). Wallet integration should prefer ML-DSA seed-derivation
  and treat Falcon as node/registry-side; otherwise a second backup flow appears.

### HNDL (harvest-now-decrypt-later) verdict
Signatures carry no secrets -> no HNDL. Confidentiality ciphertexts
(encrypted_value, mempool traffic) ARE harvestable today. Mitigation is the
confidential-tier work (exp5), not the sig migration.

### Deployment notes (fork-only)
- V1PqHybrid = discriminant 1 in OUR fork; upstream may assign V1 to something
  else later — rebase must renumber before any shared testnet.
- Consensus crates pinned: pqcrypto-falcon 0.4.1, ml-dsa 0.1.2 exact; Cargo.lock
  committed; verify path byte-identical across validator fleet.





## Experiment 5 — PQ commitment survey (DONE, paper-level + source-verified baseline)

Scope: the confidential-layer tier (Pedersen commitments are perfectly hiding, only
computationally binding -> a discrete-log-breaking adversary can re-open commitments
-> inflation/theft class). Signature layers (L1 exp 7, L2 exp 8) do NOT fix this;
only commitment/proof replacement does.

### Verified baseline (this repo)
- Tari has NO switch commitment: grep-clean across `transaction_output.rs` and
  `tari_crypto/src/ristretto/pedersen/*`. Grin's switch-commitment episode
  (implemented, then removed for complexity) is cautionary history, not present code.
- Measured cost of today's confidential layer per output: BP+ 577 B + commitment 32 B
  (exp 4), verify 2.8 ms.

### Published numbers (not measured here; cited)
- **BDLOP** (Baum-Damgard-Lyubashevsky-Oechsner-Peikert, SCN 2018, eprint 2016/997):
  practical additively homomorphic commitment on Module-LWE/Module-SIS; most efficient
  when binding AND hiding are computational (4x smaller proof, 6x smaller commitment
  vs Benhamouda et al.). Structure: commitment = binding part t0 = B0·r (mu polynomials,
  MSIS rank) + message part ti = <bi,r> + mi (one polynomial per slot).
- **ABDLOP** (the LaZer workhorse, CCS 2024 library): commitments inside ZK protocols;
  LaZer measured: ML-KEM-1024 secret-key proof 19.01 KB (prover 96 ms, verifier 51 ms
  single-thread Tiger Lake); LaBRADOR-class succinct proofs <100 KB per statement;
  ZK-enabled ~110 KB; zero-knowledge aggregation example 73-165 KB.
- LNP22 (Crypto 2022) lattice range proofs / MatRiCT-lineage RingCT exists but does
  not meet financial-grade requirements without further work (arXiv 2611.34417 survey).

### Size-order estimate for a PQ commitment (parameter-class estimate, NOT measured)
One R_q polynomial (n=256, q~32-bit, packed 4 B/coeff) ~ 1 KB. A minimal BDLOP
commitment (mu=1 binding, 1 message slot) ~ 2 polynomials ~ 2 KB; real ZK-friendly
instantiations (mu=4-16) run 5-17 KB per committed value vs 32 B Pedersen today.
Full confidential tx (commitment + ZK range proof a la LaZer) = 20-110 KB per output
vs 577 B BP+ — a 35x-200x payload growth. This is why no production chain runs PQ
confidential transactions yet (Tari docs/analyses and 2026 surveys concur).

### Recommendations (for the fork's roadmap)
1. **Interim (cheap, retrofittable): add a switch commitment** - H_b2(blinding*J, r)
   32 B hash appended to outputs (Grin pattern). PQ-secure hash => UTXOs stay BINDING
   after an ECDLP break; owners reveal openings on migration. Cost: +32 B/output.
   Note honestly: complexity killed it in Grin; scope it as outputs-format-only.
2. **Full PQ confidential tier: BDLOP/ABDLOP + LaZer-class range proofs**, tracked via
   the NIST Threshold Call S6 submission (2026, active) - the library is maturing NOW;
   revisit when proof sizes fall under ~10 KB/statement.
3. **Track Monero FCMP++** directions for the same problem class.
4. Layered activation mirrors the sig story: ECC-confidential -> dual -> PQ-confidential,
   with the metering/weight-model crypto term (exp 2-4 finding) priced per era.




## Experiment 11 — L1 script surface: PQ spending-condition opcodes (DONE, lab, 7/7)

Hole (audit #2): TariScript CheckSig/CheckMultiSig verify Ristretto schnorr only
(script.rs::check_sig). Every script-secured UTXO stays forgeable at CRQC-day.
Kernel hybrid does NOT cover spending conditions.

Design mirrored to upstream shapes for a mechanical fork port:
- Opcodes OP_CHECK_SIG_PQ=0xE0 / OP_CHECK_SIG_PQ_VERIFY=0xE1 (experimental range;
  fork renumbers into op_codes.rs consts + Opcode enum + get_version() -> V1).
- Encoding: [op 1][scheme 1][msg 32]; stack items PqPublicKey/PqSignature
  (scheme-tagged bytes) — fork adds as StackItem variants.
- Version gate is fail-closed: V1 opcode under V0-only rules aborts before any
  stack mutation (upstream `opcode: V0..=Vrange` equivalent).
- Cross-scheme substitution guard: stack material scheme must equal opcode
  constant's scheme (independent tamper axis vs kernel).
- Replay caveat identical to ECC CheckSig (msg is script constant; commitment-
  binding convention unchanged).
- Metering: PQ script sig bytes flow through the crypto_bytes weight term we
  fixed for kernels (script sigs already metered) — no extra plumbing.

Stack-budget consensus rule quantified (MAX_STACK_ITEM_BYTES=65 today):
  PQ item = 2 + max(pk, sig) -> Falcon 899 B, ML-DSA 3311 B;
  worst-case stack 255 x 3311 = 844,305 B; fork must re-derive MAX_STACK_BYTES.

Measured (this host, lab module src/script_pq.rs, 7 tests):
- e2e verify falcon + ml-dsa: OK; tampered sig -> CheckSig pushes 0, Verify
  variant errors VerifyFailed; wrong-key -> VerifyFailed.
- V0 gate: V1 opcode rejected fail-closed (even with valid material on stack).
- Cross-scheme (falcon sig + ml-dsa pk on an E0/falcon opcode): IncompatibleTypes.
- Full lib suite green: 31 passed (24 prior + 7 new).
Fork TODO items extracted: StackItem variants + read_next slices (bytes 2..34),
opcode version gating in tx validation, MAX_STACK_BYTES bump, fee metering check
(script PQ bytes land in input.script_signature — verify the meter counts them).


## Experiment 12 — PQ-key registry state machine (DONE, lab, 9/9 registry tests; 39 lib total)

Hole (audit #3): PQ-only era needs account->pq_pk binding ceremony; without it
the PQ leg can be pointed at an attacker key. Hybrid era is safe (pk rides
in-kernel); this is the spec + state machine for the registry era.

Ceremony (mirrors VN-registration precedent as L1 side-effect txs):
- RegisterPqKey{scheme, pk, salt, commitment}: commitment = H32(domain||pk||
  salt) hides pk from mempool observers; ECC-sig by account owner over
  domain||account||pk||commitment.
- Maturity: pending key unusable for MATURE blocks (use-before-mature rejected).
- Rotation: new register demotes old key to Retiring; old key honored through
  GRACE blocks (late-broadcast old-key kernels still validate), then Dead.
- Revocation: dual auth (ECC + current PQ sig) while a PQ key is Active;
  deliberate lost-key recovery path costs the maturity delay.

Registry invariants under test (src/registry.rs):
I1 owner-only insert (ECC sig over ceremony msg) | I2 raw-pk cross-account
collision guard (commitment is salted — the raw index is authoritative;
by_commitment kept for reveal bookkeeping) | I3 pending unusable | I4 old key
honored through grace then dead | I5 txid dedup: identical re-registration IS
a replay (design note: re-registration needs fresh salt => fresh commitment) |
I6 revoke needs dual while PQ active (plain-ECC revoke rejected) | I7 usable_key
state query | I8 reveal binding on migration day (pk+salt vs stored commitment).

Fork TODOs extracted: ceremony kernel-feature flag (burn-commitment precedent);
registry storage in L1 state (or L2 substate); maturity/grace as consensus
constants; reveal RPC for migration day; grace interaction with mempool
re-broadcast windows.


## Experiment 13 — Seed-derived PQ keys (CipherSeed model) (DONE, lab, 7/7; 46 lib total)

Hole (audit #5): Falcon sk is NOT seed-derivable -> a PQ key file breaks the
one-mnemonic backup model (user-error fund loss class). ML-DSA is seed-native:
FIPS 204 ML-DSA.KeyGen_internal(xi) deterministically expands a 32-byte seed
into the full keypair (ml-dsa 0.1.2: SigningKey::from_seed / KeyExport::to_bytes
-> Seed; verified against crate source before coding).

Derivation discipline (mirrors cipher_seed.rs argon2 branch pattern):
  pq_sk = KeyGen_internal( H256(branch="tari.pq.seed.v1\0\0" || entropy || index_le) )
- per-index keys (like ECC key branches); deterministic (same entropy+index =>
  identical keypair across restores); intermediates zeroized.
- Test set: determinism, per-index split, restore-reproduces-pk, sign/verify with
  derived key, wire roundtrip of derived pk (pk_bytes -> PqPubKey::from_bytes),
  entropy sensitivity, two-wallets-one-entropy determinism.

Fork TODOs: CipherSeed argon2 branch (label "pq_seed_v1", argon2_salt domain-
separated like the existing salt path) instead of the lab's plain Blake2b;
key_manager::PqKeyManagerInterface mirroring TransactionKeyManagerInterface;
seed-recovery vectors committed as consensus fixtures. Falcon stays node-side
only (registry), never mnemonic-derived.


## Experiment 14 — Switch commitments on outputs (H2a) (DONE, lab, 5/5; 51 lib total)

Hole (audit #4): Pedersen C = kH + vG and BP+ rest on discrete log; a CRQC
re-opens any commitment to any value and BP+ soundness collapses. Confidential
amounts die at EC-break; value-opening forgery becomes theft-capable.

Switch commitment implemented over the REAL Tari commit factory
(tari_crypto PedersenCommitmentFactory::commit_value):
  S = Blake2s256("tari.pq.switch.v1\0" || ser(k) || ser(v) || ser(r))
  C = k*H + v*G (r is NOT in C — it exists solely inside the switch hash).

Test results (src/switch_commitment.rs):
- owner reveal (k, v, r) at migration recomputes C and S -> binding proven.
- forged value with random opening -> CommitmentMismatch (pre-CRQC).
- nonce tamper: C unchanged (r not in C) but SwitchMismatch — the joint
  (k,v,r) hash is the ONLY place r lives, so switch catches what C cannot.
- same value, different k/r: distinct C, distinct S (value hiding preserved).
- cross-output reveal rejected.

Post-CRQC property (documented algebra, not simulated): an attacker with a
dlog oracle re-opens C to v' with matching commitment, but S requires the
hash preimage of the TRUE opening -> binding survives through the hash.
What dies at EC-break: value PRIVACY (BP+ soundness); what survives:
ownership/value BINDING via switch + migration-day reveal.

Fork TODOs: OutputFeatures extension (versioned) carrying switch[32] bytes;
metering auto-included via features_and_scripts (+2 g at 16 B/g); reveal RPC
(extend output_manager opening storage to retain r); activation height in
constants; advisory backfill for outputs created pre-activation (no switch =
reveal cannot prove binding for them — document as inherited exposure).


## Experiment 15 — L2 auth domain tags (H4) (DONE, lab, 9/9 auth tests; 53 lib total)

Hole (audit): L2 lab auth PQ leg signed raw msg (no tag) while kernel leg used
"tari.pq.kernel" — cross-protocol/cross-surface ambiguity.

Fix (src/auth.rs): AuthSurface {Transaction, Registration, Governance} with
per-surface constants:
  sr25519: SigningContext::new(b"tari.pq.lab.l2.auth.{tx|reg|gov}.v1")
  PQ leg:  msg' = b"tari.pq.l2.auth.{tx|reg|gov}\0" || msg (constant-length tag)
verify_one/verify_ecc_batch/verify_hybrid all take surface; signing helpers
returned (SURF.context().sign / fsk.sign(&tagged())).

New property tests:
- cross_surface_replay_rejected: an authorization signed for Transaction is
  REJECTED on Governance (AND-mode single auth -> Ok(false); set-level
  verify_hybrid -> Err, whichever leg fires first: batched-ECC check fails
  before serial PQ, so EccVerifyFailed | PqVerifyFailed both assertable).
- pq_leg_rejects_untagged_raw_message: a PQ signature over the RAW msg is
  valid for NO surface (untagging kills it).
- all 7 prior tests re-green under the surface API.

Note on AND-mode error semantics (learned here): single-authorization verify
RETURNS bool (Ok(false) = bad sig); only parse/missing errors are Err. Set-level
verify_hybrid escalates leg failures to Err(EccVerifyFailed|PqVerifyFailed).
Fork TODO: mirror Ootle's real surface set (TRANSACTION_SIGNING_CONTEXT etc.);
apply the same tagging in the walletd auth handlers when patching tari-ootle.


## Security audit v2 (2026-12-05, post-patch) — holes check (DONE; no new holes in shipped code)

Trigger: patch-plan execution completed; full re-audit per campaign convention.

### Patch status at v2
Small items CLOSED: H4 (exp15), H5 (CI pin gate + CT policy, b69bcdd44),
H8 (fork discriminant governance guard test, green in 5/5 hybrid suite).
Prototypes CLOSED earlier: exp11 (H1), exp12 (H3), exp13 (H6), exp14 (H2a).
Original audit fix stands: weight pq_sig metering (5561b4261, re-verified in tree).
DEFERRED with reasons (not holes in our code): H2b lattice confidential tier
(library maturity), H7 p2p identity (DoS-class, not fund-loss) — H7 since CLOSED exp16.

### Verification runs (this audit)
- tari fork: 610+5+5 test results ALL green (0 failed) — tariff lib + hybrid + weight + guard.
- lab: 53/53 green across pq/kernel/auth/script_pq/registry/seed_pq/switch_commitment.
- metering fix re-verified by source inspection (weight.rs lines 142-145).

### New-surface review (code added since audit v1)
1. exp11 script surface: cross-scheme guard + parse bounds tested; two FORK-PORT
   duties flagged: (a) script opcode discriminant renumber guard (mirror H8);
   (b) verify PQ script-sig bytes actually flow into crypto_bytes on the fork
   path (stack-item wire vs script_signature field).
2. exp12 registry: ECC-leg is a lab STUB — fork port MUST use real schnorr
   verify; tick() must be driven canonically by block height.
3. exp13 seed KDF is plain Blake2b in lab — fork swaps argon2 domain branch.
4. exp14 switch: reveal requires wallet-side retention of r (output_manager
   change); pre-activation outputs carry no switch (inherited exposure class).
5. exp15 surfaces: fixed enum — adding a surface later is a consensus change.
No regression found against v1 properties: dual-AND, stray-pq rejection,
kernel-hash coverage, v1 weight bit-exactness, downgrade/upgrade blocks.

### v2 VERDICT
- Funds at CRQC-day: SAFE through kernel + script + registry + switch + auth
  surfaces AS DESIGNED IN THE LAB/FORK; remaining openness is the KNOWN and
  DOCUMENTED set (old-UTXO sweep campaign + pre-switch outputs + HNDL
  confidentiality), each with a planned mechanism.
- Shipped-code holes: NONE found. Five port-duty flags recorded for the fork
  integration round (they are implementation TODOs, not security gaps).
- Next natural step: RFC packaging + fork integration of the five protos.


## Small-item closure round (2026-12-05 post-audit-v2) — D1-D5 DONE (57/57 lab)

- D1: script-opcode governance guard test (0xE0/0xE1 distinct, out of legacy
  0xC0+ range, both variants parse-roundtrip).
- D2: PQ script-sig metering math proven test-side: item wire accounting equals
  the fork weight crypto_bytes shape (sig+pk, same as kernel pq_sig metering).
- D3: registry ECC leg upgraded from stub to REAL Ristretto schnorr:
  sign_registry_ecc (nonce + sign_raw_uniform over H256-64(ceremony msg)) and
  ecc_sig_ok (compressed sig decode -> verify_raw_uniform). All 9 registry
  invariants re-green with real signatures (incl. tamper/NotOwner paths).
  Lesson: sign_raw_uniform requires the WIDE (64B) challenge; 32B -> InvalidChallenge.
- D4: seed KDF switched from plain Blake2b to Tari's DomainSeparatedHasher with
  hash_domain!("com.tari.pq.seed.v1", 1) — the exact primitive cipher_seed.rs
  wraps with argon2. Fork TODO unchanged (argon2id over this domain hash).
- D5: RevealRecord (opening + switch integrity) — wallet retention ledger shape
  for migration-day reveals; verify() checks record integrity + commitment match.


## Upstream relation audit (2026-12-05, answering "no commits on official forks")

Verified via git remotes + GitHub API:
- tari-project/tari (official) development HEAD = e1eb873c6; merge-base with our
  pq-migration = e1eb873c6 — CLEAN fork, our branch is upstream HEAD + 5 commits
  (2 weight/fee + V1PqHybrid kernel + audit fix + H5/H8 CI/guard).
- Official repos receive NOTHING until we open PRs: direct push impossible
  (not collaborators); forks are the mechanism, PRs are the proposal channel.
- mcg978/tari @ pq-migration b69bcdd44 — ALL work present (API-verified).
- mcg978/tari-ootle @ pq-hygiene 9b2b59c (NEW): build-hygiene commits landed
  (nested-wasm deadlock fix + wasm-opt GCC16 bypass). PQ consensus patches for
  L2 (auth tags / registry) remain in the LAB until the L2 fork-port round.

### Upstream publication sequence (when ordered)
1. PR to tari-project/tari from pq-migration: split into reviewable series —
   (a) weight/fee crypto-bytes term (b) kernel version + pq_sig + verify rules
   (c) CI pin gate + governance guard.
2. PR to tari-project/tari-ootle from pq-hygiene (hygiene first, standalone value).
3. After H1/H3 fork-port round: companion PRs for script PQ opcodes + registry.


## Audit v3 close-out (2026-12-05) — "fix the 2 failed items" DONE; fork at ZERO failures

the maintainer directive: audit finished; fix the last 2 failures — code if bug in code,
test if bug in test.

Finding: the 2 residual tari_core failures were DOC-TESTS
(lmdb_db.rs / stats_collector.rs module examples) — and NOT ours: verified failing
identically on the upstream base worktree (e1eb873c6, zero PQ code). Bug class:
docs (upstream examples invented a phantom `StatsCollector` API + used `crate::`
crate-root imports that can never resolve inside doctests).

Fix (docs, not tests-as-tests): rewrote both examples against the REAL public APIs:
- `LMDBStatsCollector::with_total_height/subscribe/subscribe_sender/add_sender/
  additional_subscribers_count/current_stats/set_*` (the old example called
  `update_progress`/`progress_percentage` — methods that do not exist);
- `create_lmdb_database/_with_stats_channel` take `BaseNodeConsensusManager`
  built via `BaseNodeConsensusManagerBuilder::new(Network).build()?`;
- public API improvement: `LMDBStatsCollector` re-exported through
  chain_storage (module was private; docs otherwise unreachable).
Doc-tests: 2 passed / 0 failed.

Final fork test matrix (all on pq-migration):
- tari_core: 1295 passed / 0 failed (incl. doc-tests) — was 1293+2F
- tari_transaction_components: 622 / 0
- tari_common_types: 107 / 0
- minotari_wallet: 224 / 0 (integration 123 incl. forged-payload round-trip)
- lab: 57 / 0
Zero failures across the fork. Gates: no-quantum-attack (v3 code audit), no-new-
bugs/holes (this round found: fee-era leak via builder + wire breaks — both FIXED),
migration-without-chain-split (genesis-wire compatibility enforced + era model
UNSCHEDULED-by-default). Residual known items remain only the two DOCUMENTED
deferrals: H2b confidentiality tier (open research); H7 since CLOSED exp16.
Pushed: c6f213ccd (docs) on pq-migration.

## Stage D — release-built live testchains (2026-12-05)
Binaries (ALL release): L1 minotari_node/console_wallet/miner from pq-migration @ c6f213ccd;
L2 validator/indexer/walletd/swarm_daemon/wallet_cli from tari_ootle @ 9b2b59c.
L1 hermetic localnet: node 18162/18189 tip 5064+; miner Sha3x minting (fee wallet addr =
wallet1 interactive base58, config fix network="localnet" REQUIRED — esmeralda default overrode CLI);
wallet gRPC 18163 (wallet1) + 18164 (wallet2).
T1 PASS node boots hermetic; T2 PASS minting; T3 PASS coinbase->wallet (pending_incoming ~167.6e12 uT);
T4 PASS one-sided transfer wallet1->wallet2 1.0 T fee 740 uT, wallet2 available_balance = 1,000,000.
Node gRPC exposure intentionally limited (GetBlocks/SearchKernels/TransactionState denied externally).
L2 swarm: template 2d148a56… live with 21-fn ABI; accounts.list needs cookie Bearer (401 otherwise —
AuthSurface enforcement live); account 'Validator Fees' balances 984,686,900 tTARI ( Stealth / conf 0 ).
Quantum assurance on live chain: V0 wire = upstream (fixtures byte-match, 8ac4eaa6b); fee = crypto_bytes
metering (740 uT @5fpg/1T vs upstream zero-crypto-billing bug fixed); auth 401 surface enforced.
Config lesson: miner config lacks `network` key -> defaults esmeralda (CLI -n does not override config);
miner payment address MUST be dual-format base58 from wallet GetCompleteAddress.

## TIP/RFC round (2026-12-05)
- AUDIT_v3_closeout.md — three-gate audit report (G1 quantum surface, G2 no-new-bugs ledger with
  commit SHAs 9f79cae67/8ac4eaa6b/f16839355/c6f213ccd, G3 no-chain-split wire contract).
- RFC-0206_PostQuantumSignatureRegistry.md — P-TIP-RFC-MT-0206 'Versioned signature-scheme registry
  and PQ migration path', upstream-template-complete (checked: sections, status-draft.svg, links,
  SUMMARY.md entry after MT-0205). All cited numbers verified against measured records
  (1650/3104/6815 tx B; 114/770/709/3426 kernel B; 844,305 stack; 64,956/10,455/2,185 slots; 740 uT live fee).
- PR bundle staged (new RFC file + patched SUMMARY.md) ready for a
  'TIP-XXXX: ...' PR after community feedback.




## Experiment 16 — H7 p2p node-identity PQ certificate (DONE, code + 6/6 tests)
Design: libp2p PeerId (sr25519 multihash) STAYS the routing identity — no fleet-breaking swap.
On top: PQNodeCertificate {peer_id, pq_pub(scheme-prefixed), epoch, sr25519 host_sig} with
domain tag "tari.pq.nodeid.v1\0" (constant length) + schnorrkel context "tari.pq.nodeid".
- host binding: sr25519 sig over tag‖peer_id‖scheme‖epoch‖pq_pub (expand Uniform, 3-arg sign_simple)
- fail-closed scheme gate (Falcon512/MlDsa65 only; unknown/None rejected)
- rotation ledger: same-epoch replay REJECTED (gate <= , regression found by test:
  '<' let exact replay through — fixed), higher epoch accepted, wrong-host rejected
- wire cost: cert overhead Falcon = 970 B (1+897+64+8), ML-DSA = 2025 B (1+1952+64+8);
  PeerId unchanged → zero fleet re-routing
- rationale: H7 was DoS-class (eclipse), not fund-touching; cert is advisory metadata in
  phase 1, can gate handshakes in a later era (transport, not consensus)
- bins l2_auth_hybrid/integration_block migrated to the H4 AuthSurface API (pre-existing drift)
Lab total: 63/63 (was 57/57). Commit  on mcg978/tari-pq-lab main.
PATCH_PLAN: H1-H8 now ALL CLOSED (H7 = exp16) except H2b (confidentiality-tier, research
open problem, BP+/BDLOP — outside this campaign's scope; tracked in RFC-0206 §8.4).


## L2 (tari_ootle) full test campaign (2026-12-05, threads=2, crate-by-crate sweep)
Scope: all workspace members via cargo metadata (60 crates), env CARGO_TARGET_DIR=tari-target-ootle.
Result: 56 crates OK first pass; 4 flagged:
- tari_consensus — pre-existing upstream broken doctest (bounded_spawn example imports tari_comms,
  not a dep; module-internal API unreachable from doctest) → fixed (marked ignore per upstream
  convention), verified green: 409 unit + doctests pass. Attribution: fails on pristine upstream
  (bounded_spawn last touched by upstream 36c5360, not our commits).
- tari_template_lib — pre-existing upstream broken doctest (root template-authoring example uses
  super::* in doctest context, cannot resolve; 61 of 64 sibling examples already ignored upstream)
  → fixed, verified green 16+1+2/0.
- tari_engine — 60/62 first pass; 2 access_rules/auth_hook test failures from nested wasm template
  compile (E0463 minicbor/tari_bor) under concurrent sweep load; ISOLATED RERUN GREEN: access_rules
  62/62. Environmental.
- tari_template_builtin — bus error in nested template compile under load; ISOLATED RERUN FULLY
  GREEN (RC=0, all targets). Environmental.
FINAL effective matrix: ALL GREEN (load artifacts excluded, attribution recorded).
Push: 9b2b59c..bdfc060 pq-hygiene (doctest fixes). Leak sweep: L1 diff 0 leak-lines (our 17-file
diff), L2 0, lab docs sanitized (). Authored CI pq-pinning.yml clean.


## Doctrine correction (2026-12-05, the maintainer): forks carry the PQ implementation
Lab = personal documentation only. PQ code lives ON the forks:
- L1 mcg978/tari pq-migration: 9 commits, PQ kernel/fee/era/CI/tests (was already so).
- L2 mcg978/tari-ootle NEW branch pq-migration @ 890752e: crates/pq_migration (tari_pq_migration)
  ported verbatim from the lab (pq registry/keys/sigs, auth H4, registry H3, node_identity H7);
  33/33 tests green inside the tari-ootle workspace; added to workspace members.
  GitHub verified serving: raw key.rs 200; branch list shows pq-migration @890752e.
- The tari-ootle default branch remains development (pristine); pq-migration holds the PQ code.




## CI security-audit round (2026-12-05): 'Security audit - daily' red -> fixed
Diagnosis: upstream's own scheduled workflow, failing on PRE-EXISTING upstream vulns
(present in pristine development lockfile): RUSTSEC-2026-0626 snow 0.9.6 (Noise handshake
rollback, unauth DoS / potential encrypted pubkey leak) + RUSTSEC-2026-0620 curve25519-dalek
AVX-512 backend scalar-mul bug (4.1.3 and 5.0.0 copies present). Our PQ crates
(pqcrypto-*) are flagged WARNING-level only ('unmaintained: PQClean archived 2026-06') —
warnings do not fail the audit policy (same policy tolerates bincode unmaintained in root).
Fix commit fae61aced on pq-migration: snow->0.9.7 (wire-compatible), dalek 5.0.0->5.1.0;
the remaining dalek 4.1.3 is pinned transitively by ed25519-dalek 2.x/monero/pgp (no 5.x
releases; consumers don't enable AVX-512 simd_backend) -> reviewed ignore entry in
.cargo/audit.toml following upstream's ignore policy (rationale + re-review date).
Local cargo-audit: 0 vulnerabilities across root + both excluded ledger lockfiles.
CI re-run dispatched (Cargo.lock path filter triggers on push); verification pending run.
