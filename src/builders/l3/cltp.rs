//! ISO 8602 Connectionless Transport Protocol (CLTP) (`cltp`) Layer 3 wire payload builder.
//!
//! Standard: ISO 8602 / X.234 (IP proto 29, UD TPDU 0x40).

use alloc::vec::Vec;

use crate::ast::CltpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `cltp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x40, 0x00, 0x00];

/// Builds a `cltp` wire payload from `spec` and `payload_bytes`.
pub fn build_cltp_payload(
    _ctx: &WireContext<'_>,
    spec: &CltpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let li = spec.li.unwrap_or(1);
    let tpdu = spec.tpdu.unwrap_or(0x40);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.push(li);
    body.push(tpdu);
    body.extend_from_slice(&DEFAULT_BODY[2..]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
