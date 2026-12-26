//! ADwin Communication Protocol (`adwin`) Layer 7 wire payload builder.
//!
//! Standard: Jager ADwin Real-Time DAQ UDP Protocol (UDP 6543).

use alloc::vec::Vec;

use crate::ast::AdwinSpec;
use crate::builders::WireContext;

/// Default zero-modifier `adwin` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `adwin` wire payload from `spec` and `payload_bytes`.
pub fn build_adwin_payload(
    _ctx: &WireContext<'_>,
    spec: &AdwinSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_ext = spec.count.is_some() || spec.fifono.is_some();
    let hdr_len = if has_ext { 40 } else { DEFAULT_BODY.len() };
    let mut body = Vec::with_capacity(hdr_len + payload_bytes.len());
    body.extend_from_slice(&spec.pkttype.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&spec.status.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&spec.pktindex.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&spec.val1.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&spec.val2.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&spec.val3.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&spec.blocksize.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(&spec.address.unwrap_or(0).to_le_bytes());
    if has_ext {
        body.extend_from_slice(&spec.count.unwrap_or(0).to_le_bytes());
        body.extend_from_slice(&spec.fifono.unwrap_or(0).to_le_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
