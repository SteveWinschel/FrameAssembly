//! IEEE 802.3ah Ethernet OAM PDU (`oampdu`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.3ah Clause 57 (Slow Protocols subtype 0x03).

use alloc::vec::Vec;

use crate::ast::OampduSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `oampdu` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x03, 0x00, 0x50, 0x00, 0x01, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x02, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `oampdu` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_oampdu_frame(
    ctx: &WireContext<'_>,
    spec: &OampduSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(flags) = spec.flags {
        let fb = flags.to_be_bytes();
        body[1] = fb[0];
        body[2] = fb[1];
    }
    if let Some(code) = spec.code {
        body[3] = code;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8809,
        &body,
    ))
}
