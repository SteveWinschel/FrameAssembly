//! Oracle / BEA Tuxedo ATMI (`tuxedo`) Layer 7 wire payload builder.
//!
//! Standard: Oracle Tuxedo ATMI wire framing (Wireshark packet-tuxedo.c).

use alloc::vec::Vec;

use crate::ast::TuxedoSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tuxedo` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x91, 0x03, 0x98, 0x75, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default Tuxedo magic number (`0x91039875`).
const DEFAULT_MAGIC: u32 = 0x9103_9875;
/// Default Tuxedo payload bytes (8 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Builds a `tuxedo` wire payload from `spec` and `payload_bytes`.
pub fn build_tuxedo_payload(
    _ctx: &WireContext<'_>,
    spec: &TuxedoSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TuxedoSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.magic.unwrap_or(DEFAULT_MAGIC).to_be_bytes());
    out.extend_from_slice(&spec.opcode.unwrap_or(16).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
