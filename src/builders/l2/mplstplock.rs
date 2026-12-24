//! MPLS-TP Lock Instruct (RFC 6435 LI) (`mplstplock`) Layer 2 wire builder.
//!
//! Standard: RFC 6435 (GAL Label 13 + G-ACh 0x0026).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::MplstplockSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mplstplock` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x26, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mplstplock` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mplstplock_frame(
    ctx: &WireContext<'_>,
    spec: &MplstplockSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.ver.unwrap_or(1);
    if ver > 15 {
        return Err(CompilerError::BackendError(String::from(
            "mplstplock ver exceeds 4-bit limit",
        )));
    }
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    body[8] = ver << 4;
    if let Some(reserved) = spec.reserved {
        body[9] = reserved;
    }
    if let Some(refreshtimer) = spec.refreshtimer {
        body[10..12].copy_from_slice(&refreshtimer.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8847,
        &body,
    ))
}
