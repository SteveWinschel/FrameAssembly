//! ETSI GeoNetworking (ITS-G5 / V2X) (`gnw`) Layer 2 wire builder.
//!
//! Standard: ETSI EN 302 636-4-1 v1.4.1.

use crate::ast::GnwSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `gnw` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_gnw_frame(
    ctx: &WireContext<'_>,
    spec: &GnwSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let basicnh = spec.basicnh.unwrap_or(1) & 0x0F;
    let lifetime = spec.lifetime.unwrap_or(0x52);
    let rhl = spec.rhl.unwrap_or(1);
    let commonnh = spec.commonnh.unwrap_or(0) & 0x0F;
    let htype = spec.htype.unwrap_or(1) & 0x0F;
    let hstype = spec.hstype.unwrap_or(0) & 0x0F;
    let tcval = spec.tcval.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0);
    let mhl = spec.mhl.unwrap_or(1);
    let gnaddr = spec.gnaddr.unwrap_or([0; 6]);
    let lat = spec.lat.unwrap_or(0);
    let lon = spec.lon.unwrap_or(0);
    let speed = spec.speed.unwrap_or(0);
    let heading = spec.heading.unwrap_or(0);
    let mut body = Vec::with_capacity(36 + payload_bytes.len());
    body.push((ver << 4) | basicnh);
    body.push(0);
    body.push(lifetime);
    body.push(rhl);
    body.push(commonnh << 4);
    body.push((htype << 4) | hstype);
    body.push(tcval);
    body.push(flags);
    body.extend_from_slice(&0u16.to_be_bytes());
    body.push(mhl);
    body.push(0);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&gnaddr);
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&lat.to_be_bytes());
    body.extend_from_slice(&lon.to_be_bytes());
    body.extend_from_slice(&((speed & 0x7FFF) as u16).to_be_bytes());
    body.extend_from_slice(&heading.to_be_bytes());
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8947,
        &body,
    ))
}
