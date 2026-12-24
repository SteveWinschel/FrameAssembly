//! EtherIP (Ethernet-within-IP Encapsulation) (`etherip`) wire builder.
//!
//! Standard: RFC 3378.

use crate::ast::EtheripSpec;
use crate::builders::WireContext;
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

/// Builds a `etherip` wire payload from `spec` and `payload_bytes`.
pub fn build_etherip_payload(
    _ctx: &WireContext<'_>,
    spec: &EtheripSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = u16::from(spec.version.unwrap_or(3) & 0x0F);
    let res = spec.reserved.unwrap_or(0) & 0x0FFF;
    let dstmac = spec
        .innerdstmac
        .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    let srcmac = spec
        .innersrcmac
        .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let inner_et = spec.innerethertype.unwrap_or(0x0800);
    let cvlan = spec.cvlan.unwrap_or(0) & 0x0FFF;
    let innerpcp = u16::from(spec.innerpcp.unwrap_or(0) & 0x07);
    let src_ip = match spec.innersrcip {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 1),
    };
    let dst_ip = match spec.innerdstip {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 2),
    };
    let proto = spec.innerproto.unwrap_or(17);
    let sport = spec.innersport.unwrap_or(1234);
    let dport = spec.innerdport.unwrap_or(5678);
    let mut body = Vec::with_capacity(66 + payload_bytes.len());
    body.extend_from_slice(&((ver << 12) | res).to_be_bytes());
    body.extend_from_slice(&dstmac);
    body.extend_from_slice(&srcmac);
    if cvlan != 0 || innerpcp != 0 {
        body.extend_from_slice(&0x8100u16.to_be_bytes());
        body.extend_from_slice(&((innerpcp << 13) | cvlan).to_be_bytes());
    }
    body.extend_from_slice(&inner_et.to_be_bytes());
    body.extend_from_slice(&build_inner_ipv4(
        src_ip, dst_ip, proto, sport, dport, 0, 64,
    ));
    let inner_len = body.len() - 2;
    if inner_len < 60 {
        body.resize(body.len() + (60 - inner_len), 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
