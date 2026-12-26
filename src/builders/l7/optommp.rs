//! Opto 22 OptoMMP Memory Map Protocol (`optommp`) Layer 7 wire payload builder.
//!
//! Standard: Opto 22 OptoMMP Protocol Guide (Doc 1465, UDP/TCP 2001).

use alloc::vec::Vec;

use crate::ast::OptommpSpec;
use crate::builders::WireContext;

/// Default 48-bit IEEE 1394 register offset (`0x0000_FFFF_F030`).
pub(crate) const DEFAULT_DST_OFFSET: u64 = 0x0000_FFFF_F030;

/// Builds a `optommp` wire payload from `spec` and `payload_bytes`.
pub fn build_optommp_payload(
    _ctx: &WireContext<'_>,
    spec: &OptommpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&[]);
    let datalen = spec
        .datalen
        .unwrap_or_else(|| data.len().min(u16::MAX as usize) as u16);
    let mut body = Vec::with_capacity(16 + data.len() + payload_bytes.len());
    body.extend_from_slice(&spec.destid.unwrap_or(0).to_be_bytes());
    body.push((spec.tl.unwrap_or(0) & 0x3F) << 2);
    let tcode = spec.tcode.unwrap_or(5) & 0x0F;
    let rcode = spec.rcode.unwrap_or(0) & 0x0F;
    body.push((tcode << 4) | rcode);
    body.extend_from_slice(&spec.srcid.unwrap_or(0).to_be_bytes());
    let off_bytes = spec.dstoffset.unwrap_or(DEFAULT_DST_OFFSET).to_be_bytes();
    body.extend_from_slice(&off_bytes[2..8]);
    body.extend_from_slice(&datalen.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
