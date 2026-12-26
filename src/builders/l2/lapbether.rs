//! LAPB over Ethernet (0x6000) (`lapbether`) Layer 2 wire builder.
//!
//! Standard: Linux LAPBETHER / X.25 LAPB (EtherType 0x6000).

use alloc::vec::Vec;

use crate::ast::LapbetherSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `lapbether` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x04, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `lapbether` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_lapbether_frame(
    ctx: &WireContext<'_>,
    spec: &LapbetherSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let data = spec.lapbdata.as_deref().unwrap_or(&[0u8; 2]);
    let lapblen = spec
        .lapblen
        .unwrap_or_else(|| u16::try_from(2usize.saturating_add(data.len())).unwrap_or(u16::MAX));
    let addr = spec.addr.unwrap_or(1);
    let ctrl = spec.ctrl.unwrap_or(1);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len().max(4 + data.len()) + payload_bytes.len());
    body.extend_from_slice(&lapblen.to_le_bytes());
    body.push(addr);
    body.push(ctrl);
    body.extend_from_slice(data);
    if body.len() < DEFAULT_BODY.len() {
        body.resize(DEFAULT_BODY.len(), 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x6000,
        &body,
    ))
}
