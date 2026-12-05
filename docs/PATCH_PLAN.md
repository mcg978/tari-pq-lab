# Tari PQ Migration — Hole-Patching Plan (post-audit)

Owner: tari-pq-lab (mcg978). Base: audit 2026-12-05 (this repo, EXPERIMENTS.md §Security audit).
Activation scaffolding: Tari ConsensusConstants key on `effective_from_height` with a strict
constants-file chain — every era below plugs in as a new constants entry; no protocol revolution
required. Order = fund-risk first.

════════════════════════════════════════════════════════
P0 — H1: ECC-only spending scripts (old UTXOs forgeable at CRQC-day)
════════════════════════════════════════════════════════
Hole: TariScript `CheckSig`/`CheckMultiSig`/`CheckSigVerify` verify Ristretto
schnorr (`script.rs:653`). Every UTXO whose spending condition is script-based
stays forgeable once a CRQC exists. Kernel hybrid does NOT cover this surface.
Mechanism (four sub-steps):
 1. Script opcode version bump — `OpcodeVersion` already exists in consensus
    scaffolding (V0..=V0 today). Add `OpcodeVersion::V1`:
    - new opcodes `CheckSigPq` (0x??) / `CheckMultiSigPq` carrying a
      PqScheme-tagged signature + pk (same wire format as kernel pq_sig);
    - `stack.rs::StackItem::Signature` becomes versioned enum
      (RistrettoSchnorr | PqKernelSignature).
 2. Sweep path (UX of migration): PQ-only script accounts get NEW addresses
    derived from ML-DSA keys (seedable via CipherSeed — see P2); users send
    old UTXOs → new PQ-secured outputs before the CRQC deadline height.
    Deadline semantics for OLD utxos: none needed if sweep is voluntary —
    but recommend an advisory "sweep-by" height in constants (informational).
 3. Fee/weight: PQ script sigs counted by the SAME crypto_bytes term we just
    fixed for kernels (script sigs already metered; PQ extension automatic).
 4. Activation: constants entry sets `opcode: V0..=V1` from height H;
    validators reject V1-script pre-H and V0-only-script post-H2 (dual window).
Est: opcode parse/execute ~200 LOC + tests in `tari_script` +
`transaction_components` (script_context) + lab prototype first (exp11).
Tests: tamper matrix (sig/pk/msg), cross-scheme substitution, mixed-era block
with both script versions (mirrors pq_hybrid_kernel.rs pattern).

════════════════════════════════════════════════════════
P0 — H3: Registry-era PQ key binding ceremony (consensus-critical spec)
════════════════════════════════════════════════════════
Hole: dual/hybrid era binds pq_pk by carrying it in-kernel (safe). PQ-only era
(V3) needs account→pq_pk binding, else PQ leg points at attacker keys.
Mechanism: binding transactions (L1):
  - `RegisterPqKey { scheme: PqScheme, pk_commitment: H(pk||salt), sig: ECC }`
    new kernel features flag or dedicated L1 payload tx (pick: kernel feature
    flag, mirrors burn commitment precedent);
  - key rotation = new register tx after MATURE_W blocks; old key honored
    during GRACE_W windows (replay safety);
  - validators maintain pq_pk registry in state; V3 kernel verify looks up
    pk by account address; carries scheme byte only (1-2 B on-wire).
Spec deliverable: TIP document + lab exp12 (registry state machine + replay/
rotation tests). Est: spec 1 doc, impl state layer ~400 LOC.

════════════════════════════════════════════════════════
P1 — H2: Confidentiality survival (Pedersen/BP+/encrypted_value)
════════════════════════════════════════════════════════
Hole: Shor breaks commitment binding + BP+ soundness + ephemeral DH. HNDL on
amount privacy is active today (traffic/ledger recordable NOW).
Two-tier response (from exp5 recommendations):
 1. Switch commitments (interim, cheap): add `switch_commitment =
    H_b2(v*G_commit_opening, r)` 32 B to Output features; binding survives
    EC-break; owners can reveal at migration. Outputs-only change, versioned
    through OutputFeatures version (+32 B metered 16 B/g → +2 g/output).
    Est: ~150 LOC + proof-of-opening RPC for migration day.
 2. Lattice confidential tier (long-term): BDLOP/ABDLOP commitments + LaZer-
    class proofs, parked until library matures (<10 KB/statement). Track NIST
    threshold call S6. No code now; RFC section + monitoring ticket.
HNDL mitigation (transport): PQ-hybrid KEM for p2p/wallet transport: ML-KEM-768
hybrid in noise pattern (X25519+ML-KEM, CFvX style). Scope: tari comms stack
(infrastructure), separate workstream, protects future traffic not past.

════════════════════════════════════════════════════════
P1 — H6: PQ secret keys in the wallet (backup/derivation UX)
════════════════════════════════════════════════════════
Hole: Falcon sk not seed-derivable; a PQ-key file breaks "one mnemonic" model
and users WILL mishandle backups (fund loss = user-error class, not crypto).
Mechanism: prefer ML-DSA-65 for all wallet-side PQ keys:
  - CipherSeed extension: entropy → ML-DSA seed via domain-separated KDF
    (argon2 branch "pq_seed_v1", matches existing argon2_salt pattern in
    cipher_seed.rs); Falcon only node/registry-side.
  - Seed recovery tests: mnemonic → sk → pk == registered pk (lab exp13).
Est: ~200 LOC in common_types/key_manager + lab vectors.

════════════════════════════════════════════════════════
P2 — H4: L2 auth domain tags (lab→prod hygiene)
════════════════════════════════════════════════════════
Mechanism: pq_msg = b"tari.pq.l2.auth.{surface}\0" || msg for each auth surface
(tx/reg/governance). Change in lab auth.rs + rerun 25/25; mirror into
tari-ootle patch when auth versioning lands upstream. Est: ~30 LOC.

════════════════════════════════════════════════════════
P2 — H5: Constant-time PQ implementations + pinning discipline
════════════════════════════════════════════════════════
Mechanism: verifier side can keep PQClean-clean (public inputs only); signer
side: ML-DSA (RustCrypto — audit its CT status at bump time) or PQClean avx2
feature flags behind a build policy; Cargo.lock pinned & CI-checked (lock file
already committed). Add CI job asserting exact crate sha. Est: config + CI.

════════════════════════════════════════════════════════
P2 — H7: p2p identity (sr25519) migration
════════════════════════════════════════════════════════
DoS-class only. Mechanism: hybrid peer keys (ECC+ML-DSA) advertised in peer
info; PeerId stays ECC-derived (compat), authenticity verified by either leg.
After PQ-deadline, committee prefers PQ leg. Est: ~150 LOC in p2p crate;
defer until H1/H3 merge.

════════════════════════════════════════════════════════
P3 — H8: fork governance guards (process)
════════════════════════════════════════════════════════
- Discriminant renumber check: CI test asserting V1PqHybrid==1 fails loudly on
  rebase onto upstream that claims a different V1 (compile-time enum compare).
- Upstream PR packaging: pq_kernel_sig.rs + kernel + weight + script-v1 as
  4 reviewable PRs (kernel-registry first).
- RFC: "Versioned signature-scheme registry & PQ migration path" citing our
  measured numbers — converts fork to proposal (answers Fox's ask).

════════════════════════════════════════════════════════
Execution order & gates (each step: lab → fork → tests → push)
  exp11: script CheckSigPq prototype (lab)          → then fork patch (P0-H1)
  exp12: pq-key registry state machine (lab)        → then spec (P0-H3)
  exp13: ML-DSA seed derivation vectors (lab)       → then CipherSeed patch (P1-H6)
  switch-commitment output patch (P1-H2a)           → activation constants
  auth domain tags (P2-H4)                          → lab + upstream mirror
  CI pinning + RFC (P3)                             → continuous
Every hole closed in the fork BEFORE any shared testnet; renumber guard first
on rebase. Success = audit table surfaces 1-8 moved to "protected" with
evidence links, rerun of this audit as gate.
