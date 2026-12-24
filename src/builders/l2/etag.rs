//! IEEE 802.1BR Bridge Port Extension (E-TAG) (`etag`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1BR-2012 / IEEE 802.1Q.

use crate::ast::EtagSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds an inner IPv4 packet carrying UDP (or minimal TCP / port+payload header) with valid checksums.
fn build_inner_ipv4(
    src_ip: core::net::Ipv4Addr,
    dst_ip: core::net::Ipv4Addr,
    proto: u8,
    sport: u16,
    dport: u16,
    dscp: u8,
    ttl: u8,
) -> Vec<u8> {
    let mut l4 = Vec::with_capacity(24);
    if proto == 17 {
        l4.extend_from_slice(&sport.to_be_bytes());
        l4.extend_from_slice(&dport.to_be_bytes());
        l4.extend_from_slice(&12u16.to_be_bytes());
        l4.extend_from_slice(&[0, 0]);
        l4.extend_from_slice(b"TEST");
        let mut ph = Vec::with_capacity(12 + l4.len());
        ph.extend_from_slice(&src_ip.octets());
        ph.extend_from_slice(&dst_ip.octets());
        ph.push(0);
        ph.push(17);
        ph.extend_from_slice(&(l4.len() as u16).to_be_bytes());
        ph.extend_from_slice(&l4);
        let csum = crate::builders::carriers::internet_checksum(&ph);
        let final_csum = if csum == 0 { 0xFFFF } else { csum };
        l4[6..8].copy_from_slice(&final_csum.to_be_bytes());
    } else if proto == 6 {
        l4.extend_from_slice(&sport.to_be_bytes());
        l4.extend_from_slice(&dport.to_be_bytes());
        l4.extend_from_slice(&1u32.to_be_bytes());
        l4.extend_from_slice(&0u32.to_be_bytes());
        l4.push(0x50);
        l4.push(0x02);
        l4.extend_from_slice(&64240u16.to_be_bytes());
        l4.extend_from_slice(&[0, 0, 0, 0]);
        l4.extend_from_slice(b"TEST");
        let mut ph = Vec::with_capacity(12 + l4.len());
        ph.extend_from_slice(&src_ip.octets());
        ph.extend_from_slice(&dst_ip.octets());
        ph.push(0);
        ph.push(6);
        ph.extend_from_slice(&(l4.len() as u16).to_be_bytes());
        ph.extend_from_slice(&l4);
        let csum = crate::builders::carriers::internet_checksum(&ph);
        l4[16..18].copy_from_slice(&csum.to_be_bytes());
    } else {
        l4.extend_from_slice(&sport.to_be_bytes());
        l4.extend_from_slice(&dport.to_be_bytes());
        l4.extend_from_slice(&[0, 0, 0, 0]);
        l4.extend_from_slice(b"TEST");
    }
    let total_len = (20 + l4.len()) as u16;
    let mut pkt = Vec::with_capacity(20 + l4.len());
    pkt.push(0x45);
    pkt.push((dscp & 0x3F) << 2);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.push(ttl);
    pkt.push(proto);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    let ip_csum = crate::builders::carriers::internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt.extend_from_slice(&l4);
    pkt
}

/// Builds a `etag` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_etag_frame(
    ctx: &WireContext<'_>,
    spec: &EtagSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let epcp = u16::from(spec.epcp.unwrap_or(0) & 0x07);
    let edei = u16::from(spec.edei.unwrap_or(false));
    let ing_base = spec.ingressecidbase.unwrap_or(10) & 0x0FFF;
    let res = u16::from(spec.reserved.unwrap_or(0) & 0x03);
    let grp = u16::from(spec.grp.unwrap_or(0) & 0x03);
    let ecid_base = spec.ecidbase.unwrap_or(20) & 0x0FFF;
    let ing_ext = spec.ingressecidext.unwrap_or(0);
    let ecid_ext = spec.ecidext.unwrap_or(0);
    let inner_et = spec.innerethertype.unwrap_or(0x0800);
    let src_ip = match spec.innersrcip {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 1),
    };
    let dst_ip = match spec.innerdstip {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 2),
    };
    let sport = spec.innersport.unwrap_or(1234);
    let dport = spec.innerdport.unwrap_or(5678);
    let mut body = Vec::with_capacity(40 + payload_bytes.len());
    body.extend_from_slice(&((epcp << 13) | (edei << 12) | ing_base).to_be_bytes());
    body.extend_from_slice(&((res << 14) | (grp << 12) | ecid_base).to_be_bytes());
    if ing_ext != 0 || ecid_ext != 0 {
        body.push(ing_ext);
        body.push(ecid_ext);
    }
    body.extend_from_slice(&inner_et.to_be_bytes());
    let inner = build_inner_ipv4(src_ip, dst_ip, 17, sport, dport, 0, 64);
    body.extend_from_slice(&inner);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x893F,
        &body,
    ))
}
