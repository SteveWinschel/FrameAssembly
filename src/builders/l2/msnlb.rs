//! Microsoft Network Load Balancing (NLB) Heartbeat (`msnlb`) Layer 2 wire builder.
//!
//! Standard: Microsoft NLB Cluster Heartbeat (`EtherType = 0x886F`).

use crate::ast::MsnlbSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

/// Parses an IPv4 string safely, defaulting to `10.0.0.2`.
fn parse_v4(val: &str) -> [u8; 4] {
    val.parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(10, 0, 0, 2))
        .octets()
}

/// Builds an `msnlb` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_msnlb_frame(
    ctx: &WireContext<'_>,
    spec: &MsnlbSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(1496 + payload_bytes.len());
    body.resize(1496, 0);
    body[0..4].copy_from_slice(&spec.signature.unwrap_or(3_235_774_911).to_le_bytes());
    body[4..8].copy_from_slice(&spec.version.unwrap_or(2).to_le_bytes());
    body[8..12].copy_from_slice(&spec.hostid.unwrap_or(1).to_le_bytes());
    let cip = spec.clusterip.map_or([10, 0, 0, 2], parse_v4);
    let hip = spec.hostip.map_or([10, 0, 0, 2], parse_v4);
    body[12..16].copy_from_slice(&cip);
    body[16..20].copy_from_slice(&hip);
    body[20..22].copy_from_slice(&spec.myhostid.unwrap_or(0).to_le_bytes());
    body[22..24].copy_from_slice(&spec.defaulthostid.unwrap_or(0).to_le_bytes());
    body[24..26].copy_from_slice(&spec.convstate.unwrap_or(0).to_le_bytes());
    body[26..28].copy_from_slice(&spec.portrules.unwrap_or(0).to_le_bytes());
    body[28..32].copy_from_slice(&spec.hostcode.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(payload_bytes);

    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x886F,
        &body,
    ))
}
