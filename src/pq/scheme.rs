//! PQ scheme registry: identity, wire prefixes, and validation.

/// PQ scheme identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqScheme {
    Falcon512,
    MlDsa65,
}

/// Experimental prefix range (production would register a dedicated range).
pub const PQ_PREFIX_EXPERIMENTAL_MIN: u8 = 0xF0;
pub const PQ_PREFIX_EXPERIMENTAL_MAX: u8 = 0xFF;

impl PqScheme {
    pub fn prefix(self) -> u8 {
        match self {
            PqScheme::Falcon512 => 0xF1,
            PqScheme::MlDsa65 => 0xF2,
        }
    }

    pub fn from_prefix(b: u8) -> Option<Self> {
        match b {
            0xF1 => Some(PqScheme::Falcon512),
            0xF2 => Some(PqScheme::MlDsa65),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PqScheme::Falcon512 => "Falcon-512",
            PqScheme::MlDsa65 => "ML-DSA-65",
        }
    }

    /// Maximum serialized signature bytes (spec constants).
    pub fn sig_max_bytes(self) -> usize {
        match self {
            PqScheme::Falcon512 => 666,  // PQCLEAN_FALCON512_CLEAN_CRYPTO_BYTES
            PqScheme::MlDsa65 => 3309,   // FIPS 204 fixed size
        }
    }

    /// Serialized public key size (spec constants).
    pub fn pk_bytes(self) -> usize {
        match self {
            PqScheme::Falcon512 => 897,  // PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES
            PqScheme::MlDsa65 => 1952,   // FIPS 204 fixed size
        }
    }

    /// Serialized secret key size (spec constants; ML-DSA seed is 32 B only).
    pub fn sk_bytes(self) -> usize {
        match self {
            PqScheme::Falcon512 => 1281, // PQCLEAN_FALCON512_CLEAN_CRYPTO_SECRETKEYBYTES
            PqScheme::MlDsa65 => 32,     // seed-only
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_roundtrip() {
        for s in [PqScheme::Falcon512, PqScheme::MlDsa65] {
            assert_eq!(PqScheme::from_prefix(s.prefix()), Some(s));
        }
    }

    #[test]
    fn prefixes_in_experimental_range() {
        for s in [PqScheme::Falcon512, PqScheme::MlDsa65] {
            assert!((PQ_PREFIX_EXPERIMENTAL_MIN..=PQ_PREFIX_EXPERIMENTAL_MAX).contains(&s.prefix()));
        }
    }

    #[test]
    fn spec_sizes_match_measured() {
        // measured in experiment 1 (this crate's exp1); registry must agree
        assert_eq!(PqScheme::Falcon512.pk_bytes(), 897);
        assert_eq!(PqScheme::Falcon512.sig_max_bytes(), 666); // observed 653 variable <= max 666 (measured)
        assert_eq!(PqScheme::MlDsa65.pk_bytes(), 1952);
        assert_eq!(PqScheme::MlDsa65.sig_max_bytes(), 3309);
    }
}
