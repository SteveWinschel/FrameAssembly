//! SSCOPMCE (ITU-T Q.2111) (`sscopmce`) Layer 3 wire payload builder.
//!
//! Standard: ITU-T Q.2111 (IANA 128).

use alloc::vec::Vec;

use crate::ast::SscopmceSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sscopmce` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Builds a `sscopmce` wire payload from `spec` and `payload_bytes`.
pub fn build_sscopmce_payload(
    _ctx: &WireContext<'_>,
    spec: &SscopmceSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.padlen {
        body[0] = v & 0x03;
    }
    if let Some(v) = spec.pdutype {
        body[1] = v & 0x0F;
    }
    if let Some(seq) = spec.sendseq {
        let be = (seq & 0x00FF_FFFF).to_be_bytes();
        body[5..8].copy_from_slice(&be[1..4]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
