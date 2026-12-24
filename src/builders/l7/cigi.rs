//! Common Image Generator Interface v3 (`cigi`) Layer 7 wire payload builder.
//!
//! Standard: SISO-STD-009 / CIGI v3.3 Simulation Interface (UDP 8004).

use alloc::vec::Vec;

use crate::ast::CigiSpec;
use crate::builders::WireContext;

/// Builds a `cigi` wire payload from `spec` and `payload_bytes`.
pub fn build_cigi_payload(
    _ctx: &WireContext<'_>,
    spec: &CigiSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let packetid = spec.packetid.unwrap_or(1);
    let lastig = spec.lastigframe.unwrap_or(0);
    let default_size = if lastig != 0 { 24 } else { 16 };
    let packetsize = spec.packetsize.unwrap_or(default_size).max(16);
    let version = spec.version.unwrap_or(3);
    let dbnum = spec.dbnum.unwrap_or(0);
    let igmode = spec.igmode.unwrap_or(0);
    let byteorder = spec.byteorder.unwrap_or(0x8000);
    let framecnt = spec.framecnt.unwrap_or(0);
    let timestamp = spec.timestamp.unwrap_or(0);

    let mut body = Vec::with_capacity(usize::from(packetsize) + payload_bytes.len());
    body.push(packetid);
    body.push(packetsize);
    body.push(version);
    body.push(dbnum);
    body.push(igmode);
    body.push(0x00);
    body.extend_from_slice(&byteorder.to_be_bytes());
    body.extend_from_slice(&framecnt.to_be_bytes());
    body.extend_from_slice(&timestamp.to_be_bytes());
    if packetsize >= 24 {
        body.extend_from_slice(&lastig.to_be_bytes());
        body.extend_from_slice(&[0u8; 4]);
    }
    if body.len() < usize::from(packetsize) {
        body.resize(usize::from(packetsize), 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
