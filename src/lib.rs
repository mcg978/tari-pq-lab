//! Shared PQ cryptography for the Tari PQ lab experiments.
//! Scheme registry + bytes-first wrappers around Falcon-512 (PQClean C)
//! and ML-DSA-65 (FIPS 204 final, pure Rust).

/// PQ scheme registry: scheme identity + serialized-key prefix.
/// Prefixes live in an experimental range (0xF0-0xFF); production would register its own.
pub mod pq;

/// L1 hybrid kernel (versioned dual-sign prototype).
pub mod kernel;
/// L2 hybrid authorization sets (sr25519 + PQ).
pub mod auth;

/// PQ secret key wrappers (sign + derive public).
pub use pq::key::PqSecretKey;
/// PQ public key with a bytes-only verify path.
pub use pq::pubkey::PqPubKey;
/// Scheme identity + prefix.
pub use pq::scheme::{PqScheme, PQ_PREFIX_EXPERIMENTAL_MAX, PQ_PREFIX_EXPERIMENTAL_MIN};
/// Length-prefixed, scheme-tagged PQ signature.
pub use pq::sig::PqSignature;

/// Length of the prefix+length header on the wire PQ signature blob.
pub const PQ_SIG_HEADER_BYTES: usize = 3; // prefix(1) + len(2, LE)
