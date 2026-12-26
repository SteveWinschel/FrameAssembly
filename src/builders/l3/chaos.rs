//! Chaosnet (CHAOS) (`chaos`) Layer 3 wire payload builder.
//!
//! Standard: MIT AI Memo 628 / Moon 1981 (IANA 16 / EtherType 0x0804).

use alloc::vec::Vec;

use crate::ast::ChaosSpec;
use crate::builders::WireContext;

/// Default zero-modifier `chaos` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x02, 0x01, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `chaos` wire payload from `spec` and `payload_bytes`.
pub fn build_chaos_payload(
    _ctx: &WireContext<'_>,
    spec: &ChaosSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.opcode {
        body[0] = v;
    }
    let mut word1 = u16::from_be_bytes([body[2], body[3]]);
    if let Some(v) = spec.fwdcnt {
        word1 = (word1 & 0x0FFF) | (u16::from(v & 0x0F) << 12);
    }
    if let Some(v) = spec.bytecnt {
        word1 = (word1 & 0xF000) | (v & 0x0FFF);
    }
    body[2..4].copy_from_slice(&word1.to_be_bytes());
    if let Some(v) = spec.dstaddr {
        body[4..6].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.dstidx {
        body[6..8].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.srcaddr {
        body[8..10].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.srcidx {
        body[10..12].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.pktnum {
        body[12..14].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.ackpkt {
        body[14..16].copy_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
