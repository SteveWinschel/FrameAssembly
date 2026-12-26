//! Fortinet FGCP Cluster Session Sync (`fgcpsess`) Layer 2 wire builder.
//!
//! Standard: Fortinet FortiGate Cluster Protocol Session Sync (EtherType 0x8893).

use alloc::vec::Vec;

use crate::ast::FgcpsessSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `fgcpsess` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11, 0x26, 0xCE,
    0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E, 0x00, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `fgcpsess` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_fgcpsess_frame(
    ctx: &WireContext<'_>,
    spec: &FgcpsessSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    if let Some(inner) = &spec.innerip {
        body.extend_from_slice(&DEFAULT_BODY[..4]);
        body.extend_from_slice(&inner[..inner.len().min(1460)]);
        while body.len() < 52 {
            body.push(0);
        }
    } else {
        body.extend_from_slice(DEFAULT_BODY);
    }
    if let Some(v) = spec.magic {
        body[0..2].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.sesstype {
        body[2..4].copy_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8893,
        &body,
    ))
}
