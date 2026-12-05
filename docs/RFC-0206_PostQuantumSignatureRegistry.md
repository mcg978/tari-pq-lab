# P-TIP-RFC-MT-0206: PostQuantumSignatureRegistry

| TIP             | [P-TIP-RFC-MT-0206](#p-tip-rfc-mt-0206-postquantumsignatureregistry) |
|-----------------|---------------------------------------------------------------------------|
| Title           | Versioned signature-scheme registry and PQ migration path                 |
| Last Modified   | 2026-12-05                                                                |
| Authors         | mcg978                                                                    |
| Status          | Proposed                                                                  |
| Type            | RFC                                                                       |
| Created         | 2026-12-05                                                                |
| References      | [I-TIP-RFC-MT-0182](RFC-0182_CommitmentSignatures.md), [RFC-0173_Versioning](RFC-0173_Versioning.md), [MT-0201 TariScript](RFC-0201_TariScript.md) |

## Versioned signature-scheme registry and post-quantum migration path

![status: draft](theme/images/status-draft.svg)

# Licence

[The 3-Clause BSD Licence](https://opensource.org/licenses/BSD-3-Clause).

Copyright 2026 The Tari Development Community

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
following conditions are met:

1. Redistributions of this document must retain the above copyright notice, this list of conditions and the following
   disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
   disclaimer in the documentation and/or other materials provided with the distribution.
3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products
   derived from this software without specific prior written permission.

THIS DOCUMENT IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS", AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## Language

The keywords "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED",
"NOT RECOMMENDED", "MAY" and "OPTIONAL" in this document are to be interpreted as described in
[BCP 14](https://tools.ietf.org/html/bcp14) (covering RFC2119 and RFC8174) when, and only when, they appear in all
capitals, as shown here.

## Disclaimer

This document and its content are intended for information purposes only and may be subject to change or update
without notice.

This document may include preliminary concepts that may or may not be in the process of being developed by the Tari
community. The release of this document is intended solely for review and discussion by the community regarding the
technological merits of the potential system outlined herein.

## Goals

Give Tari a standing, consensus-safe mechanism to adopt post-quantum signature schemes — and future schemes of any
family — without another breaking consensus change per swap:

1. A **versioned scheme registry**: one byte selects the signature scheme wherever a signature or its public key is
   serialized on the base layer (transaction kernels; by extension script signatures).
2. A **hybrid signing mode** so PQ adoption does not remove ECC security before PQ verification is battle-tested.
3. A **fee-model hook** so signature bytes are priced by the actual payload, not by an ECC-era constant.
4. A **no-chain-split migration contract**: every historical byte on the base layer remains byte-identical; new
   schemes activate only through explicit version gates.

The proposal is grounded in executed work and production precedents: an end-to-end patched Tari fork with V0/v1
dual-sign kernels (all suites green), a live PQ hybrid prototype, and measured operating data from chains that
already run PQ signatures in production (TideCoin since Dec 2020; ArielCoin).

## Related Requests for Comment

* [RFC-0182: Commitment signatures](./RFC-0182_CommitmentSignatures.md) — the ECC CAPK signature this registry
  extends.
* [RFC-0173: Versioning](./RFC-0173_Versioning.md) — the version-negotiation pattern the registry follows.
* [RFC-0201/0202: TariScript and opcodes](./RFC-0201_TariScript.md) — script-side signature verification surface.

## Description

### 1. Background: what breaks under PQ

Tari's consensus signatures are ECC (Schnorr CAPK per RFC-0182). Shor's algorithm breaks that assumption, and the
"harvest now, use later" threat applies to anything signed today if keys or signatures remain verifiable and
valuable in a future with large quantum computers. A migration has three hard constraints:

* **Consensus-safety.** Any change to how historical bytes serialize or hash breaks every existing node, wallet and
  fixture.
* **Fee honesty.** PQ signatures are 10-30x larger than ECC ones. If the fee/weight model prices crypto payloads as
  a constant, fees stop reflecting real block cost (see measured numbers below).
* **Scheme pinning.** "Dilithium" is not one scheme: round-3 Dilithium3 and final FIPS-204 ML-DSA-65 are wire-
  incompatible despite both "being Dilithium". A migration that does not pin exact variants invites forks of forks.

### 2. The registry (the core artifact)

A single **registry module** defines the canonical table:

| Code (1 byte) | Scheme | pk B | sig B | wire layout |
|---|---|---|---|---|
| 0x00 | ECC Ristretto Schnorr (RFC-0182 CAPK) | 32 | 64 | current, unchanged |
| 0x01 | Falcon-512 (PQClean reference) | 897 | 653 | `[code][pk][sig]` |
| 0x02 | ML-DSA-65 (FIPS-204 final) | 1952 | 3309 | `[code][pk][sig]` |
| 0xFF | experimental (never consensus-active) | any | any | off-ledger testing only |

Design rules (MUST):

* **R1.** Every kernel carries `kernel_version`. `0x00`-area versions MUST serialize **byte-identically to today's
  format** — same field order, same codec primitives, same hash. This is the no-chain-split contract (G3). New
  versions prefix the version byte and append the scheme-encoded leg.
* **R2.** Signature and public-key serialization is always `[scheme_code][payload]`. Deserialization MUST reject
  unknown codes (fail closed) and MUST NOT allocate before checking `code → (pk_len, sig_len)` against the registry.
* **R3.** The fee/weight model gains a `crypto_bytes_per_gram` term: the meter sums the actual serialized bytes of
  cryptographic payloads (kernel signature including the PQ leg, script signatures carrying PQ items), so fees
  track payload reality for every scheme in the registry.
* **R4.** Verification gates on version: a V0-era ruleset MUST reject any non-V0 payload before any stack or state
  mutation (fail closed); a V1 hybrid ruleset verifies each leg with its registry scheme and domain-separated
  context tags.
* **R5.** Activation is explicit and era-based: a consensus era declares `(version, scheme set)` with an activation
  height or an "unscheduled" sentinel. Wallets and builders pick the latest **scheduled** era; nothing changes
  until the community schedules one.
* **R6.** Experimental codes (`0xF0-0xFF`) are allowed in non-consensus contexts only — they keep research cheap
  without ever risking an accidental activation.
* **R7.** Cross-scheme substitution MUST be rejected: each leg binds its scheme code and, for authentication-type
  signatures, a constant-length domain tag (`tari.pq.<surface>.vN`).

### 3. Hybrid mode

The kernel version `V1PqHybrid` requires **both** legs — ECC (status quo, RFC-0182) **AND** a registry PQ scheme —
verified conjunctively. Rationale: until the PQ scheme's Tari integration has production-battle-testing (as
TideCoin's Falcon has two million-plus blocks of), ECC remains the safety anchor; the PQ leg makes post-transition
forgery require breaking *both* families now, which kills harvest-now attacks immediately. Wire sizes measured in
our prototype (kernels):

| Kernel | wire bytes |
|---|---|
| v0 LegacyEcc (upstream) | 114 |
| hybrid, Falcon-512 | 770 |
| pure-PQ, Falcon-512 | 709 |
| hybrid, ML-DSA-65 | 3426 |

### 4. Fee economics (measured)

Our measured full transaction body (1 in / 2 out), upstream fee model vs payload reality:

| Scheme | grams | body bytes |
|---|---|---|
| ECC today | 126 | 1650 |
| Falcon-512 | 126 | 3104 (+88%) |
| ML-DSA-65 | 126 | 6815 (+313%) |

Upstream grams are identical across all three: the weight model charged **zero** crypto bytes. With R3, fees scale
with the registry's size constants instead. On the patched fork, a live one-sided 1.0 T transfer paid 740 µT with
the metering active — fee mechanics work unchanged at pre-activation heights.

### 5. Migration contract (no chain split)

The executed verification on our fork:

* V0 kernel bytes: **byte-identical to upstream** — verified by an LMDB reference fixture byte-match and genesis
  sanity checks restored after implementing version-gated codecs (borsh, bincode store, serde JSON).
* Genesis bytes unchanged: opening a PQ-capable era does not retroactively rewrite `version_zero` kernels.
* Old wallets and nodes: read and participate in `V0` eras without any code change (inherited behavior); PQ-ready
  wallets are a version bump, not a protocol change.
* Scheduling: an era with `(V1PqHybrid, {Falcon-512})` at a future height flips activation exactly once, per R5.

### 6. Production precedent (why the registry shape is proven)

* **TideCoin** has run Falcon-512-only signatures since Dec 2020: ~660 B signatures, ~900 B public keys, 2.3M+
  blocks, no reported crypto or consensus incident. Its v1.0 code carries the exact pattern this TIP codifies: a
  one-byte scheme prefix (Falcon-1024 + ML-DSA-44/65/87 registered) with size constants derived from the registry
  for its fee/size math. Notably, its new schemes are coded but still await an activation height — the crypto is
  not the slow part of a migration; rollout governance is.
* **ArielCoin** runs Dilithium3 (round-3 spec, deliberately wire-incompatible with final FIPS-204) end to end:
  pk 1952 B, sig 3293 B. Its lesson is R2 in practice: pin the exact variant, measure sizes from real signed
  transactions (their measured 1-input tx is 5372 B, material for per-kilobyte fee math), and never assume
  "same family = same bytes".

### 7. Implementation status (evidence, not promises)

All items below are executed on the fork `mcg978/tari pq-migration` (evidence branch, not consensus-audited for
mainnet):

* versioned kernel `TransactionKernelVersion { V0, V1PqHybrid }` with version-gated borsh/serde/hash codecs —
  V0 bytes and hashes upstream-identical;
* `pq_kernel_sig.rs` scheme-tagged PQ signature verification (Falcon-512, ML-DSA-65 legs);
* `weight.rs` `crypto_bytes_per_gram` metering, tested to charge PQ signature + public-key bytes exactly
  (9/9 weight tests);
* `consensus_constants.rs` era model with `version_zero(pq_active: bool)` and UNSCHEDULED sentinel;
* script-side PQ opcodes `OP_CHECK_SIG_PQ/VERIFY` with fail-closed V0 rejection and consensus-number
  re-derivation (max stack 844,305 B under ML-DSA-65);
* CI pinning guard for PQ crate versions (rebuild reproducibility across the validator fleet);
* test matrix at close: tari_core 0 failures (1293 unit + doctests), transaction_components 622/0,
  common_types 107/0, wallet 224/0, PQ lab 57/57; live hermetic localnet with 5,000+ blocks, working
  coinbase and one-sided transfers on the patched release binaries.

### 8. Open questions for the community

1. Kernel-slot budget: all-kernel worst case blocks drop from 64,956 (ECC) to 10,455 (Falcon) or 2,185 (ML-DSA)
   kernels per 7 MiB body. Where does the community want the kernel-bytes ceiling?
2. Should the hybrid mode be AND (both legs mandatory) or a graded mix per input type?
3. Does the community prefer Falcon-512 first (smaller, NIST-approved, less battle-standardized) or ML-DSA-65
   (FIPS-final, larger) as the first scheduled PQ leg — and what is the production-track criteria (TideCoin-style
   uptime, formal Tari audits) before SCHEDULING an activation?
4. BP+ (bulletproof) commitments are the remaining ECC-hardness dependency; a PQ homomorphic replacement is an
   open research item (BDLOP-family / Monero FCMP++ direction). Out of scope here, flagged for a future TIP.

# Change Log

| Date       | Change     | Author |
|------------|------------|--------|
| 2026-12-05 | Initial proposed draft | mcg978 |
