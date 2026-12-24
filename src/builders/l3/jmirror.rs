//! Juniper Packet Mirror (JMIRROR) (`jmirror`) wire builder.
//!
//! Standard: Juniper JUNOS Dynamic Flow Capture / JMIRROR (UDP 30030).

use crate::ast::JmirrorSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

/// Builds a `jmirror` wire payload from `spec` and `payload_bytes`.
pub fn build_jmirror_payload(
    _ctx: &WireContext<'_>,
    spec: &JmirrorSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let iid = spec.interceptid.unwrap_or(1);
    let sid = spec.sessionid.unwrap_or(1);
    let proto = spec.innerproto.unwrap_or(17);
    let sport = spec.innersport.unwrap_or(1234);
    let dport = spec.innerdport.unwrap_or(5678);
    let dscp = spec.innerdscp.unwrap_or(0);
    let ttl = spec.innerttl.unwrap_or(64);
    let mut body = Vec::with_capacity(64 + payload_bytes.len());
    body.extend_from_slice(&iid.to_be_bytes());
    body.extend_from_slice(&sid.to_be_bytes());
    if spec.innerip6 == Some(true) {
        let s6 = match spec.innersrcip {
            Some(IpAddr::V6(v6)) => v6,
            _ => Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
        };
        let d6 = match spec.innerdstip {
            Some(IpAddr::V6(v6)) => v6,
            _ => Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2),
        };
        let mut l4 = Vec::with_capacity(12);
        l4.extend_from_slice(&sport.to_be_bytes());
        l4.extend_from_slice(&dport.to_be_bytes());
        l4.extend_from_slice(&12u16.to_be_bytes());
        l4.extend_from_slice(&[0, 0]);
        l4.extend_from_slice(b"TEST");
        let mut ph = Vec::with_capacity(40 + l4.len());
        ph.extend_from_slice(&s6.octets());
        ph.extend_from_slice(&d6.octets());
        ph.extend_from_slice(&(l4.len() as u32).to_be_bytes());
        ph.extend_from_slice(&[0, 0, 0, proto]);
        ph.extend_from_slice(&l4);
        let csum = crate::builders::carriers::internet_checksum(&ph);
        let fc = if csum == 0 { 0xFFFF } else { csum };
        l4[6..8].copy_from_slice(&fc.to_be_bytes());
        let tc = dscp << 2;
        body.push(0x60 | (tc >> 4));
        body.push(tc << 4);
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&(l4.len() as u16).to_be_bytes());
        body.push(proto);
        body.push(ttl);
        body.extend_from_slice(&s6.octets());
        body.extend_from_slice(&d6.octets());
        body.extend_from_slice(&l4);
    } else {
        let src_ip = match spec.innersrcip {
            Some(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::new(10, 0, 0, 1),
        };
        let dst_ip = match spec.innerdstip {
            Some(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::new(10, 0, 0, 2),
        };
        body.extend_from_slice(&build_inner_ipv4(
            src_ip, dst_ip, proto, sport, dport, dscp, ttl,
        ));
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
