//! QNX6 QNET LWL4 Protocol (0x8204) (`qnet`) Layer 2 wire builder.
//!
//! Standard: QNX Neutrino QNET Ethernet LWL4 (EtherType 0x8204).

use alloc::vec::Vec;

use crate::ast::QnetSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `qnet` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `qnet` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_qnet_frame(
    ctx: &WireContext<'_>,
    spec: &QnetSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.ver {
        body[0] = v;
    }
    if let Some(v) = spec.flags {
        body[1] = v;
    }
    if let Some(data) = &spec.lwl4data {
        let len = data.len().min(44);
        body[2..2 + len].copy_from_slice(&data[..len]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8204,
        &body,
    ))
}
