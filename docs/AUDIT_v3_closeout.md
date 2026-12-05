# Tari PQ Migration — Audit v3 Close-out Report
Campaign: L1 (tari pq-migration fork) + L2 (tari-ootle) + tari_pq_lab
Date: 2026-12-05
Author: mcg978  -- FORK-INTERNAL DOCUMENT, not for the RFC repo

## Scope & method
Three-gate audit declared by the maintainer:
  G1. Quantum attack no longer possible on the patched surfaces
  G2. No new bugs or security holes introduced by the PQ patch
  G3. Old wallets/nodes migrate without a chain split
Method: fresh-source re-audit (PASS 1-4: finding ledger, new-surface attack-vector
checklist, code verification, cross-cutting property checks), zero-PQ base control
worktree (/tmp/tari_base @ e1eb873c6) for attribution of any suspicious test failure,
heavy suites at --test-threads=2 (fd-exhaustion flakes above that).

## Hole ledger (H1-H8) and their closures
H1 script PQ sigs        CLOSED exp11  script_pq.rs 0xE0/0xE1, fail-closed V0 gate;
                                       stack caps Falcon 899 B / ML-DSA 3311 B;
                                       worst-case stack 844,305 B (consensus re-derivation)
H2a switch commitments   CLOSED exp14  switch_commitment.rs (5/5 tests)
H3 PQ key registry       CLOSED exp12  registry.rs ECC-signed ceremony, replay-safe (9/9)
H4 auth domain tags      CLOSED exp15  AuthSurface{tx|reg|gov}, sr25519 per-surface
                                       SigningContext + constant-length PQ tags (9/9)
H5 crypto pinning CI     CLOSED fork .github/workflows/pq-pinning.yml (CI gate, not advisory)
H6 seedable PQ keys      CLOSED exp13  seed_pq.rs (7/7)
H7 p2p PeerId            CLOSED exp16  PQNodeCertificate: PQ identity cert bound to the
                                       unchanged libp2p PeerId via sr25519 host sig, domain tag
                                       tari.pq.nodeid.v1, epoch replay ledger (6/6 tests;
                                       wire: +970 B Falcon / +2025 B ML-DSA, routing unchanged)
H2b confidential tier    OPEN RESEARCH (BP+/BDLOP homomorphic PQ commitment — outside
                                       campaign scope; tracked in RFC-0206 §8.4)
H8 fork governance guard CLOSED pq_hybrid_kernel.rs discriminant-conflict test (5/5)

## Audit v3 findings on our own patch (all fixed, with commits)
F1 genesis-open hard fork: version_zero() opened V1PqHybrid at height 0 on all 5
   networks -> FIXED 9f79cae67: version_zero(pq_active) parameterized; localnet PQ
   era via WeightParams::v2_pq_era().
F2 chain-format wire break: adding pq_sig to TransactionKernel changed borsh+serde
   serializations -> kernel hashes -> genesis -> 68 tests; LMDB reference fixture
   diverged by exactly one byte (Option::None pq_sig tag) ->
   FIXED 8ac4eaa6b version-gated codecs: V0 = exact upstream 7-field layout and
   upstream-identical hash(); V1PqHybrid = version prefix + PQ leg; serde visit_seq
   branches on leading version (bincode), visit_map is order-independent (live bug
   caught by forged-payload test: serde_json sorts keys).
F3 fee-era leak: ConsensusConstantsBuilder picks latest *scheduled* era; arming the
   localnet PQ era shifted wallet test fees (+1 uT); attribution proven on the base
   control worktree -> FIXED: localnet era UNSCHEDULED (u64::MAX), scheduling explicit.
F4 residual 2 failures: doc-tests referencing phantom APIs (StatsCollector,
   update_progress) and crate:: imports that cannot resolve in doctests ->
   pre-existing upstream breakage (reproduces on e1eb873c6); fixed docs against real
   APIs + LMDBStatsCollector re-export; commit c6f213ccd.
F5 fee-era + serde polish committed as f16839355 (pushed).

## Verification matrix (all green at close)
tari_core               1293+2 (doctests) = 0 failures
tari_transaction_components 622/0
tari_common_types       107/0
minotari_wallet         224/0 (integration 123, OMS 70, unit 101)
tari_pq_lab             63/63 (9 modules — incl. node_identity exp16)
tari_ootle (L2 repo)    full workspace sweep, ALL GREEN after attribution: 56 crates OK
                        first pass; 2 pre-existing upstream doctest bugs fixed+verified
                        (consensus 409+docs, template_lib 19/0); tari_engine 62/62 and
                        template_builtin full RC=0 in quiet isolated reruns (load artifacts)
Live release-built testchains (Stage D, 2026-12-05):
  L1 hermetic localnet: node+miner+2 wallet, tip 5064+, coinbase flow, one-sided
  transfer 1.0 T fee 740 uT confirmed available in receiver.
  L2 swarm: template 2d148a56.. live (21-fn ABI), account 984,686,900 tTARI,
  auth 401 without bearer (AuthSurface enforced live).
Genesis/open networks: kernel V0 bytes upstream-identical (fixture byte-match) ->
G3 satisfied: old nodes read our chain; our nodes read old chain at V0 era.

## G1 assessment (quantum attack surface)
Consensus-critical signatures on the fork path are hybrid-capable (V1PqHybrid kernel:
ECC AND PQ), script sigs have PQ opcodes with fail-closed version gates, auth surfaces
are domain-separated for both legs. Known remaining classical-risk surfaces, honestly
scoped: BP+ commitment binding (ECC hardness) — the one open research item; consensus-
relevant only in the far-future GQC scenario, tracked in RFC-0206 §8.4, not hidden.
H7 closed this round: fleet nodes can carry PQ identity certs with zero routing churn.

## Commit chain (pushed to github.com/mcg978/tari pq-migration)
45d7f0863 fee crypto-bytes + V1PqHybrid kernel + pq_kernel_sig
5561b4261 fee-meter include pq_sig bytes (9/9 weight)
b69bcdd44 H8 guard + pq-pinning.yml
9f79cae67 activation gating version_zero(pq_active)
8ac4eaa6b version-gated borsh/serde/hash codecs
ebb00aa90 CI pin fix
c6f213ccd doctest fixes (pre-existing upstream breakage)
f16839355 UNSCHEDULED localnet era + order-independent visit_map
Lab: github.com/mcg978/tari-pq-lab 92d1eda, f0530e8 (+ exp12-14)

## Assumptions & limits
- Falcon/ML-DSA parameter sets are the reference (PQClean / FIPS-204 final) sizes;
  production parameter pinning is exactly what the new TIP-RFC-MT-0206 proposes.
- GQC (large-scale quantum computer) timeline irrelevant here; we harden against
  'harvest now, decrypt later' and future proof by registry agility, not a single swap.
- H7 closed (exp16, this round); BP+ PQ replacement remains future work — the single
  open research item in the entire hole ledger.
- Leak audit (2026-12-05): L1 our-diff 0 leak lines, L2 commits 0, lab docs sanitized
  (), authored CI pq-pinning.yml clean — no local paths/tokens/campaign strings.
