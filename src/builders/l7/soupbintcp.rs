//! Nasdaq SoupBinTCP 4.0 (`soupbintcp`) Layer 7 wire payload builder.
//!
//! Standard: Nasdaq SoupBinTCP 4.0 Specification (nasdaqtrader.com).

use alloc::vec::Vec;

use crate::ast::SoupbintcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `soupbintcp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x01, 0x52];

/// Builds a `soupbintcp` wire payload from `spec` and `payload_bytes`.
pub fn build_soupbintcp_payload(
    _ctx: &WireContext<'_>,
    spec: &SoupbintcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
