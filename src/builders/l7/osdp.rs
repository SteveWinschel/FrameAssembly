//! Open Supervised Device Protocol (SIA OSDP v2.2) (`osdp`) Layer 7 wire payload builder.
//!
//! Standard: SIA OSDP v2.2 / IEC 60839-11-5 (<https://www.securityindustry.org/industry-standards/osdp/>).

use alloc::vec::Vec;

use crate::ast::OsdpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `osdp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x53, 0x00, 0x08, 0x00, 0x04, 0x60, 0xEB, 0xAA];

/// Builds a `osdp` wire payload from `spec` and `payload_bytes`.
pub fn build_osdp_payload(
    _ctx: &WireContext<'_>,
    spec: &OsdpSpec,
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
