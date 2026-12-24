//! DEC MOP Dump/Load Service (0x6001) (`mopdl`) Layer 2 wire builder.
//!
//! Standard: DEC Maintenance Operations Protocol v4 (EtherType 0x6001).

use alloc::vec::Vec;

use crate::ast::MopdlSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mopdl` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mopdl` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mopdl_frame(
    ctx: &WireContext<'_>,
    spec: &MopdlSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let moplen = spec.moplen.unwrap_or(6);
    let mopfunc = spec.mopfunc.unwrap_or(8);
    let mopdev = spec.mopdev.unwrap_or(0);
    let mopver = spec.mopver.unwrap_or(0);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(&moplen.to_le_bytes());
    body.push(mopfunc);
    body.push(mopdev);
    body.push(mopver);
    body.resize(DEFAULT_BODY.len(), 0);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x6001,
        &body,
    ))
}
