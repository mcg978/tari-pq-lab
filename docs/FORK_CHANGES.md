# PQ migration on the Tari forks — what changed, and why

This document explains the two implementation commits proposed to the Tari community
and the reasoning behind every design decision. It complements
[`EXPERIMENTS.md`](EXPERIMENTS.md) (the full measurement/experiment log with per-test
evidence) and [`RFC-0206_PostQuantumSignatureRegistry.md`](RFC-0206_PostQuantumSignatureRegistry.md)
(the normative proposal, P-TIP-RFC-MT-0206). This file answers one question:
**"what did the commits do, and why did they do it that way?"**

Method commitment carried from the lab: every number below is measured from running
code on a documented host, never estimated from papers. Design decisions cite either
a measurement, an upstream precedent, or an executed attack test.

## The branches

| Layer | Repo / branch | Single implementation commit | Shape |
|---|---|---|---|
| L1 (base layer) | `mcg978/tari`, `pq-migration` | [`f3cd0c394`](https://github.com/mcg978/tari/commit/f3cd0c394a5dc0bacb07a376cec1acb2cf1bff64) | 17 files, +1474/−105 |
| L2 (Ootle) | `mcg978/tari-ootle`, `pq-migration` | [`890752e`](https://github.com/mcg978/tari-ootle/commit/890752eee1c795c03c128ba015c60137cc73776b) | 12 files, +1739/−30 (new crate `crates/pq_migration` + workspace membership + lockfile) |
| Measurements | `mcg978/tari-pq-lab`, `main` | 63/63 tests, full experiment log | documentation + prototypes |

Both default (`development`) branches remain pristine upstream; all PQ content lives
on `pq-migration` branches, one implementation commit each, deliberately kept
reviewable as a unit. 

---

## L1 (`f3cd0c394`): versioned hybrid kernels + honest fee metering

### Change 1 — `weight.rs` / `fee.rs`: charge crypto bytes (`crypto_bytes_per_gram`)

**What.** `WeightParams` gains `crypto_bytes_per_gram: Option<NonZeroU64>`. The meter
(`calculate_body()`) sums the *actual serialized cryptographic payload*: kernel excess
signature (2×32 B scalars + 32 B compressed nonce point), input script signatures
(160 B each), output Bulletproofs+ proofs (577 B each). A scheduled PQ era sets the
gram divisor (e.g. 64 B/gram) and the sum converts to grams. `None` — the serde
default — is bit-exact legacy behavior.

**Why.** This closes the single most dangerous finding of the campaign
([EXPERIMENTS.md, exp 2–4](EXPERIMENTS.md#experiment-2-4---tx-size-model--bp-measurement-measured--source-derived-this-host)):

> Tari's weight model charges **zero** crypto bytes. `get_features_and_scripts_size()`
> counts features + script + covenant + payment_id only. Measured on a real 1-in/2-out
> transaction: ECC body 1650 B, Falcon-512 3104 B, ML-DSA-65 6815 B — and the grams
> budget is *identical* (126 g) for all three.

Under PQ, signatures grow 10–52× while fees stay flat. The grams budget would stop
binding; the body-bytes cap would bind first; fees would stop pricing block cost.
This is a consensus-economics hole that must be closed **before** any PQ activation,
not after — and because the term is `None` by default, the fix is inert at every
pre-activation height (proven by a v1-formula bit-exactness test suite and by the
live-chain measurement below).

**Verified.** `tari_transaction_components` 622/0 (incl. exact PQ-delta and serde
back-compat tests), `tari_core` mempool suite 256/256 at introduction. **Live on
chain:** a self-spend mined into a real hermetic-localnet block charged exactly the
v1 weight (148 g → 14,800 µT), matching the unit test to the gram; the same shape
under a scheduled PQ era quotes +24 g, and with ML-DSA-65 script sigs ~+90 g.
The original audit also caught (and this commit lineage fixes) that the meter must
count the PQ leg's signature **and public key** bytes too — a hybrid kernel riding
1–3 KB of PQ material at zero fee would have been ungoverned block stuffing.

### Change 2 — `transaction_kernel.rs` + `pq_kernel_sig.rs` + `transaction_kernel_version.rs`: versioned hybrid kernels

**What.**

* `TransactionKernelVersion { V0, V1PqHybrid }` (borsh discriminant byte 1).
* `TransactionKernel.pq_sig: Option<PqKernelSignature>` — `PqKernelSignature` is a
  scheme-tagged signature: `{ scheme: 0xF1 = Falcon-512 | 0xF2 = ML-DSA-65, signature, public_key }`.
* `verify_signature()` is version-gated: **V0 = ECC-only (upstream-identical), rejects
  any stray PQ material; V1PqHybrid = ECC AND PQ, both legs over the same canonical
  kernel challenge bytes**, with the PQ message domain-tagged (`tari.pq.kernel\0\0` ||
  challenge). Unknown scheme codes, truncated payloads, and missing legs fail closed
  before any state mutation.

**Why hybrid (ECC AND PQ) instead of PQ-only.** Three reasons, in priority order:

1. **Kill harvest-now attacks immediately.** The ECC leg alone remains forgeable to a
   future CRQC. Requiring *both* signatures over the same challenge means post-transition
   forgery demands breaking both families. This converts migration from a race against
   quantum progress into a buffer.
2. **Never remove a proven guarantee before its replacement is proven.** The PQ leg has
   days of Tari integration testing; ECC-Schnorr has years. AND-mode keeps ECC as the
   safety anchor until PQ verification has production battle-testing — the same staged
   logic as TideCoin's rollout, with the roles reversed to be safer.
3. **Escape hatch semantics stay clean.** Each leg is an independent tamper axis with
   attributed errors (tamper-PQ → PQ-leg error; tamper-ECC → ECC failure), tested
   against the real `AggregateBodyInternalConsistencyValidator`, not a mock.

**Why the version byte and PQ material live inside the kernel hash.** Because the
kernel MMR/tx_id chains `hash()`, stripping the PQ leg in transit or flipping the
version byte both change the kernel hash and therefore break the ECC signature over
the challenge (the challenge binds the version byte and the same hash domains are used
in both match arms). Downgrade (strip PQ, replay as V0) and upgrade (forge a PQ leg
onto a V0 kernel) are both *tested* attacks — both fail.

**Why exact crate pinning (`pqcrypto-falcon 0.4.1`, `ml-dsa 0.1.2`, lockfile
committed, CI guard — see Change 5).** "Dilithium"/"Falcon" are families, not wire
formats: round-3 Dilithium3 is deliberately wire-incompatible with final FIPS-204
ML-DSA-65 despite the name (ArielCoin runs round-3 end-to-end and had to measure its
own sizes for exactly this reason). Consensus verification must be byte-reproducible
across a fleet: same code, same sizes, same verdicts.

### Change 3 — `consensus_constants.rs`: era model, UNSCHEDULED by default

**What.** Consensus eras carry `(kernel version, scheme set)` with an activation
height or an explicit `UNSCHEDULED` sentinel; `version_zero(pq_active)` keeps genesis
V0-only. `kernel_version_range` accepts V0..=V1PqHybrid on localnet.

**Why.** "Built ≠ active" is the whole governance story. Nothing changes on any chain
until the community schedules an era (R5 in RFC-0206). The UNSCHEDULED sentinel makes
the default state of the *code* honest: the machinery is exercised daily by tests and
localnet, while the activation decision stays with governance. Genesis bytes are
untouched — opening a PQ era later does not retroactively rewrite any historical
kernel.

### Change 4 — wallet plumbing + 290-line hybrid test battery

**What.** `minotari_wallet` storage models carry the `pq_sig` field (3-line serde
default addition), so wallets can round-trip hybrid kernels through their DB without
data loss. `tests/pq_hybrid_kernel.rs` covers roundtrips both eras, AND-mode
enforcement, tamper attribution, stray-PQ-on-V0 rejection, era boundaries, and a
fork-discriminant governance guard (our V1PqHybrid = discriminant 1 is a *fork-local*
assignment; upstream may number versions differently for mainnet, and the guard test
documents that rebase-time responsibility).

**Why the guard test.** A silent discriminant collision between our fork and a future
upstream numbering would be invisible until two codebases disagree on one byte. The
test makes the collision loud at CI time instead.

### Change 5 — `.github/workflows/pq-pinning.yml` + upstream vuln hygiene

**What.** CI gate pinning PQ consensus-crate versions (rebuild reproducibility), plus
the scheduled `security-audit` workflow fixed for upstream-owned vulnerabilities
found present on pristine `development`: snow 0.9.6 → 0.9.7 (wire-compatible),
curve25519-dalek 5.0.0 → 5.1.0; remaining transitive dalek 4.1.3 handled via a
reviewed `audit.toml` ignore entry with rationale (no consumer enables the affected
AVX-512 backend). `cargo audit`: 0 vulnerabilities.

**Why.** PQ crates will sit in the consensus path once activated; their versions are
consensus constants. And an audit workflow that reds on pre-existing upstream vulns
trains everyone to ignore the workflow — fix or annotate, per upstream's own policy.

### Change 6 — two doctest repairs (`lmdb_db.rs`, `stats_collector.rs`)

**What/Why.** Not PQ: pre-existing upstream doc-tests invented a phantom
`StatsCollector` API and used `crate::` root imports that can never resolve in
doctests — verified failing identically on pristine upstream. Rewritten against the
real public API (`LMDBStatsCollector` additionally re-exported through
`chain_storage` so the docs are reachable). Included here so the fork's zero-failure
test matrix is honest, and the fix matters upstream on its own.

### Test matrix at close (all green, zero failures)

| Suite | Result |
|---|---|
| `tari_core` (incl. doc-tests) | 1,295 passed / 0 failed |
| `tari_transaction_components` | 622 / 0 |
| `tari_common_types` | 107 / 0 |
| `minotari_wallet` (incl. 123 integration, forged-payload round-trip) | 224 / 0 |
| 4 integration tests vs real consensus validator (mixed-era bodies, tamper/AND/version-gate) | 4 / 0 |

### Wire compatibility contract (the "no chain split" gate)

* V0 serialization byte-identical to upstream in all three codecs (borsh, bincode,
  serde-JSON) — verified by an LMDB reference fixture byte-match on a live chain
  (commit `8ac4eaa6b` in the audit ledger), plus genesis sanity checks.
* Old nodes/wallets: zero behavior change at V0 eras (inherited code path).
* Fee metering at pre-activation heights: term off → formula bit-exact (live-verified:
  148 g self-spend charged exactly 14,800 µT).
* Historical artifacts with no `pq_sig` field deserialize via serde default.

---

## L2 (`890752e`): `crates/pq_migration` — the Ootle signature layer

**What.** A standalone crate, ported verbatim from the verified lab (63/63 → 33/33
green inside the `tari-ootle` workspace), containing four modules:

* **`pq/` (registry, key, pubkey, sig)** — the scheme table (code → exact parameters),
  Falcon-512 and ML-DSA-65 keys/signatures behind a 3-byte PQ header (scheme byte +
  length), fail-closed decode: unknown scheme → error *before allocation* (RFC-0206
  rule R2).
* **`auth.rs`** — hybrid **sr25519 × PQ** transaction authorization sets,
  AND-mandatory, with **per-surface domain tags** for transaction / registration /
  governance (H4). The PQ leg signs `tari.pq.l2.auth.<surface>\0 || msg`; cross-surface
  replay of an authorization is rejected by test.
* **`registry.rs`** — the PQ key **registration/rotation state machine** (H3):
  ECC-signed ceremony with a salted commitment hiding the key from mempool observers,
  maturity before use, grace window on rotation, dual-auth revocation, epoch replay
  guard, txid-dedup as replay rejection.
* **`node_identity.rs`** — PQ node certificates (H7) bound to the existing **libp2p
  PeerId**: routing identity unchanged (zero fleet re-routing), host-anchored by an
  sr25519 signature over `tari.pq.nodeid.v1\0 || peer_id || scheme || epoch || pq_pub`,
  rotation ledger rejecting same-epoch replays. Advisory metadata in phase 1 —
  transport-layer, never consensus.

**Why a standalone crate rather than patching engine internals.** Three reasons:

1. **Review surface.** 1,739 lines of new crypto code in one addressable unit, testable
   (`cargo test -p tari_pq_migration`) without touching consensus — reviewers see one
   boundary. Wiring into the live engine's auth handlers is the deliberate *next*
   stage, only after review.
2. **L2's metering already exists.** Unlike L1 (Change 1 was needed because the weight
   model was crypto-blind), Ootle already prices native crypto verification in
   metering points against a per-block budget — the architectural hook our L1 work had
   to invent. The PQ surface slots in under existing metering.
3. **The batch-verify cliff is a cap decision, not a code decision.** L2 folds all
   sr25519 auth signatures of a transaction into one multiscalar mul (cap: 1,024 sigs).
   Lattice signatures cannot fold — measured cost at cap: ECC ~37 ms vs Falcon serial
   ~58 ms (1.6×, manageable) vs ML-DSA-65 ~4×. Where that cap and those metering points
   land is a governance question (RFC-0206 §8), so the code ships without hard-wiring
   an answer.

**Why domain tags (H4) matter.** Untagged PQ signatures are replayable across
protocols and surfaces — a signature over a transaction message could be replayed
against a registration surface if both surfaces end with the same bytes. Constant-length
tags make every surface a distinct cryptographic namespace. The lab caught this hole in
its own first hybrid auth implementation; the fork crate shipped with it fixed.

**Why the registry (H3) at all — hybrid already carries the PQ pk in-kernel.** True for
the hybrid era by design. But a PQ-*only* era has no ECC leg to anchor trust — without
a community-governed account→PQ-key binding ceremony, the PQ leg of any signature can
be pointed at an attacker-chosen key at migration day. The registry is that ceremony,
specified and test-exercised now so the future era has a designed path (the same
pattern as validator registration side-effect txs — an established L2 precedent).

**Support commits on the branch (not PQ).** `9b2b59c` (nested-wasm build-script
deadlock in `tari_template_builtin`: build.rs inherited CARGO_TARGET_DIR and waited
forever on the parent's lock — fixed by env-clearing so the nested wasm build uses its
own target dir; plus GCC 16 wasm-opt-sys link bypass) and `bdfc060` (two broken
upstream doctests fixed and attribution-verified on pristine upstream). These are
documented because they carry independent upstream value — they were load-bearing for
building the L2 stack itself ([Stage C, EXPERIMENTS.md](EXPERIMENTS.md#stage-c--live-l2-stack--test-dapp-on-pq-anchored-chains-done-end-to-end-verified)).

---

## Migrating existing wallets (the operator-facing view)

This migration changes one thing for a wallet: **transaction kernels gain a second
signature leg**. Outputs, Pedersen commitments, Bulletproofs+ and the mnemonic model
are untouched. What wallets do, era by era:

### V0 era (today, and until the community schedules a PQ era): nothing

* Old wallet binaries keep working unchanged — V0 kernels are the only valid kernels,
  and their acceptance path is byte-identical upstream code.
* The wallet-side change in the fork is additive: stored transaction models gain an
  optional `pq_sig` field with a serde/bincode/borsh default, so upgraded wallets read
  every pre-existing DB unchanged (verified by roundtrip tests + the wallet suite,
  224/0). Backing up a wallet DB before upgrading is still standard practice.
* Fee metering (`crypto_bytes_per_gram = None`) is a no-op at these heights; fees
  quote exactly as upstream.

### Scheduled hybrid era (V1PqHybrid): wallet upgrades, then signs twice

What a PQ-ready wallet does per outgoing transaction:

1. **Derive the PQ key from the existing seed.** ML-DSA-65 is seed-native (FIPS-204
   KeyGen from a 32-byte seed), derived per key-index through a domain-separated branch
   (`com.tari.pq.seed.v1`) of the same CipherSeed entropy — same mnemonic restore
   reproduces the same PQ keys. **This preserves the one-mnemonic backup model.**
   Falcon-512 is *not* seed-derivable (its secret key is not a 32-byte expansion) —
   the recorded recommendation is ML-DSA wallet-side, Falcon node/registry-side, so
   no second backup flow ever reaches end users.

   **Why not Falcon-512 for everything?** Its wire metrics dominate (653 B sig vs
   3,309 B; 56 µs verify, faster than today's Schnorr), so a Falcon-only design is
   tempting — but that trades three wallet-side costs for a size saving nodes don't
   need, because nodes already run Falcon in this design:
   (a) *Backup safety* — the Falcon sk cannot be expanded from a seed (FIPS-204
   ML-DSA keygen is deterministic from 32 bytes), so Falcon wallets require a second
   secret file alongside the mnemonic — the classic user-error fund-loss vector;
   (b) *Implementation assurance* — the available Falcon implementation is the
   PQClean reference build, **archived (unmaintained) since 2026-06** and not
   constant-time: signing timing on a wallet PC correlates with the secret key. On
   verifiers this is harmless (no secrets held); on wallets it is a real channel.
   ML-DSA-65 ships as a maintained pure-Rust RustCrypto crate. The production answer
   for Falcon (hardened AVX2 builds in a maintained crate) does not exist today;
   (c) *Security margin* — Falcon-512 is NIST category I; ML-DSA-65 is category III,
   double the margin for the keys that move user money.
   Cost paid by wallets for choosing ML-DSA: 2.2 ms sign (~12× Schnorr) and 3,309 B
   sigs — no throughput requirement exists wallet-side; the bytes are fee-metered
   transparently (Change 1). If a maintained constant-time Falcon wallet stack
   appears, the registry turns switching into a scheduling decision (one scheme
   byte), not a rewrite (that is the point of R2).
2. **Dual-sign each kernel:** the ECC excess signature exactly as today, plus the PQ
   signature over `tari.pq.kernel\0\0 || kernel_challenge`, attached as
   `pq_sig { scheme, signature, public_key }`. The PQ public key rides in the kernel
   during the hybrid era — no registration ceremony needed yet.
3. **Fee estimation automatically anticipates the era:** `Fee::calculate` includes the
   crypto-bytes term (96 B kernel / 160 B script / 577 B BP+ constants plus the PQ
   leg), so quoted fees never diverge from what the mempool will require.

Compatibility inside a hybrid era, honestly stated:

* Receiving: unchanged — outputs are not affected by the signature migration.
* Spending: an upgraded wallet produces hybrid kernels; a wallet that never upgrades
  keeps producing V0 kernels. Whether V0 kernels remain acceptable during the hybrid
  era is a governance dial (the era model supports the V0..=V1PqHybrid range), i.e.
  the community chooses between "old wallets can spend until the PQ-only era" and
  "hybrid mandatory at activation". Either way, **receiving never breaks and no
  user action is required before the era is scheduled.**
* Binary downgrades: a DB that has stored hybrid kernels is forward-only (bincode
  layout extends); documented, not silently promised.

### PQ-only era (future, not in scope of the current commits): registry ceremony

Hybrid kernels carry the PQ public key; a PQ-*only* era cannot — there would be no
ECC leg to anchor trust. The designed path (registry state machine, prototyped in the
lab, ported to L2): the wallet performs one ECC-signed `RegisterPqKey` side-effect
transaction (commitment-hiding the key from mempool observers), the key matures
before use, rotations keep the old key valid through a grace window, and revocation
of a lost PQ key costs the maturity delay (dual-auth recovery). This is the same
pattern as L2 validator registration. The wallet UX is a guided registration step —
the state machine and its nine tested invariants exist so this UX has a specified
foundation before anyone schedules the era.

### Migration UX summary (what a user actually experiences)

| Era | User action | Backup model |
|---|---|---|
| V0 (now) | none — upgrade wallet software whenever convenient | mnemonic unchanged |
| Hybrid scheduled | upgrade wallet once; wallet dual-signs transparently | mnemonic unchanged (ML-DSA) |
| PQ-only | one guided key-registration transaction; rotations as needed | mnemonic unchanged (ML-DSA) |

**Untouched by this migration, stated plainly:** TariScript-secured spending
conditions and the confidential layer (Pedersen/BP+) remain ECC-dependent — UTXOs
protected only by script CheckSig still need the (prototyped, port-pending) PQ script
opcodes plus a coordinated sweep campaign before a CRQC exists, and confidential
amounts are a separate research tier. The signature-layer migration is step one.

---

## The audit trail

Three full security audits ran during the campaign (v1, v2, v3;
[AUDIT_v3_closeout.md](AUDIT_v3_closeout.md) holds the final report with commit SHAs).
Summary of what they found and where it stands:

* **Found and fixed:** weight-metering missed the PQ leg's bytes (fixed in-tree,
  re-verified by source inspection); missing L2 auth domain tags (H4 → `auth.rs`);
  replay window in node-cert rotation (caught by a test, fixed); fee-era leak via
  builder + wire breaks (v3 round, fixed); upstream-owned doctest breakage (fixed for
  honest zero-failure matrices).
* **Prototyped in the lab, fork-port pending** (explicitly *not* in the two commits,
  listed so nobody assumes coverage): PQ script opcodes for TariScript
  `CheckSig`/`CheckMultiSig` (H1), the L1 registry-ceremony kernel feature (H3),
  seed-derived PQ keys for the CipherSeed backup model (H6), output switch
  commitments (H2a).
* **Open research, deliberately out of scope:** PQ confidential transactions
  (commitments/Bulletproofs+ are ECC-hardness-bound; BDLOP/ABDLOP/LaZer-class
  replacements are 20–110 KB/output today — RFC-0206 §4/§8.4. Harvest-now-decrypt-later
  applies to `encrypted_value`/DH traffic, not signatures).
* **v3 verdict:** funds at CRQC-day are safe through kernel + script(prototype) +
  registry + switch(prototype) + auth surfaces *as designed*; shipped-code holes: none
  found; the remaining openness is the documented set above with planned mechanisms.

## Why publish now

The crypto is not the slow part of a migration — rollout governance is. TideCoin has
run Falcon-512 signatures in production since December 2020 (2.3M+ blocks, no crypto
or consensus incident) and still keeps its newer registered schemes unscheduled.
Every measured number says Tari can adopt PQ signatures at a bounded, quantified
cost; the open questions (kernel-slot budget, hybrid semantics, first scheme,
scheduling criteria) are questions for the community, and they are only answerable
once working code and honest measurement exist to argue from. That is what these two
commits are for.

Feedback loop: community feedback → revised RFC-0206 → PR series split from
`f3cd0c394` per the publication sequence in EXPERIMENTS.md (fee metering → kernel
version/pq_sig → CI/guard) → activation UNSCHEDULED until governance decides.
