//! Nasdaq SoupTCP v2.0 (`nasdaqsoup`) Layer 7 wire payload builder.
//!
//! Standard: Nasdaq SoupTCP Version 2.0 Specification (LF-terminated ASCII).

use alloc::vec::Vec;

use crate::ast::NasdaqsoupSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nasdaqsoup` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x48, 0x0A];

/// Builds a `nasdaqsoup` wire payload from `spec` and `payload_bytes`.
pub fn build_nasdaqsoup_payload(
    _ctx: &WireContext<'_>,
    spec: &NasdaqsoupSpec<'_>,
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
