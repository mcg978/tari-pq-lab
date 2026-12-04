//! PQ signature: scheme-tagged, length-prefixed byte blob.

use crate::pq::scheme::PqScheme;

/// A PQ signature with its scheme identity, ready for the wire
/// (prefix(1) + len(2, LE) + bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignature {
    pub scheme: PqScheme,
    pub bytes: Vec<u8>,
}

impl PqSignature {
    /// Full wire blob: scheme prefix + little-endian length + signature bytes.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(3 + self.bytes.len());
        v.push(self.scheme.prefix());
        v.extend_from_slice(&(self.bytes.len() as u16).to_le_bytes());
        v.extend_from_slice(&self.bytes);
        v
    }

    /// Parse a wire blob back into a tagged signature.
    pub fn from_wire(data: &[u8]) -> Option<(Self, usize)> {
        if data.len() < 3 {
            return None;
        }
        let scheme = PqScheme::from_prefix(data[0])?;
        let len = u16::from_le_bytes([data[1], data[2]]) as usize;
        if data.len() < 3 + len {
            return None;
        }
        Some((
            PqSignature {
                scheme,
                bytes: data[3..3 + len].to_vec(),
            },
            3 + len,
        ))
    }

    /// Total wire length of this signature.
    pub fn wire_len(&self) -> usize {
        3 + self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_roundtrip() {
        let s = PqSignature {
            scheme: PqScheme::Falcon512,
            bytes: vec![1, 2, 3, 4, 5],
        };
        let wire = s.to_wire();
        let (back, consumed) = PqSignature::from_wire(&wire).expect("parse");
        assert_eq!(consumed, wire.len());
        assert_eq!(back, s);
        assert_eq!(wire.len(), 3 + 5);
    }

    #[test]
    fn truncated_wire_rejected() {
        let s = PqSignature {
            scheme: PqScheme::MlDsa65,
            bytes: vec![9u8; 10],
        };
        let wire = s.to_wire();
        assert!(PqSignature::from_wire(&wire[..7]).is_none());
        assert!(PqSignature::from_wire(&wire[..2]).is_none());
    }

    #[test]
    fn unknown_prefix_rejected() {
        let mut wire = vec![0x99, 3, 0, 1, 2, 3];
        assert!(PqSignature::from_wire(&wire).is_none());
        wire[0] = 0xF1;
        assert!(PqSignature::from_wire(&wire).is_some());
    }
}
