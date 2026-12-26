//! Landis & Gyr Telegyr 8979 (`lg8979`) Layer 7 wire payload builder.
//!
//! Standard: Landis & Gyr Telegyr 8979 SCADA RTU Protocol (over TCP).

use alloc::vec::Vec;

use crate::ast::Lg8979Spec;
use crate::builders::WireContext;

/// Builds an `lg8979` wire payload from `spec` and `payload_bytes`.
pub fn build_lg8979_payload(
    _ctx: &WireContext<'_>,
    spec: &Lg8979Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let header = spec.header.unwrap_or(0xFF);
    let flags = spec.flags.unwrap_or(0);
    let rtuaddr = spec.rtuaddr.unwrap_or(1) & 0x7F;
    let lastblock = spec.lastblock.unwrap_or(false);
    let funccode = spec.funccode.unwrap_or(0);
    let startpt = spec.startpt.unwrap_or(0);
    let stoppt = spec.stoppt.unwrap_or(0);

    let mut out = Vec::with_capacity(9 + payload_bytes.len());
    out.push(header);
    out.push(flags);
    out.push(rtuaddr | if lastblock { 0x80 } else { 0x00 });
    out.push(funccode);
    out.extend_from_slice(&startpt.to_be_bytes());
    out.extend_from_slice(&stoppt.to_be_bytes());
    out.push(0);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
