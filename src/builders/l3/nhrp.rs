//! Next Hop Resolution Protocol (RFC 2332) and Cisco DMVPN GRE Layer 3 wire builder.
//!
//! Serializes an [`NhrpSpec`] into an RFC 2332 NHRP packet wrapped by default inside a Cisco
//! DMVPN GRE header (`gre_proto = 0x2001` over IP protocol `47`) or emitted directly on IP
//! protocol `54` when `directip` is specified. Encodes the 20-byte fixed header, RFC 1071
//! checksum, common mandatory header (`reqid`, `nbma`, `protoaddr`, destination), and CIE or inner IP.

use crate::ast::*;
use crate::builders::WireContext;
use crate::packet::internet_checksum;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Converts an [`IpAddr`] into big-endian address bytes (`4` bytes IPv4, `16` bytes IPv6).
fn ip_octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// Builds an RFC 2332 NHRP payload over GRE `0x2001` (IP `47`) or raw IP `54` (`directip`).
pub fn build_nhrp_payload(ctx: &WireContext, spec: &NhrpSpec, payload: &[u8]) -> (Vec<u8>, u8) {
    let msg = spec.msg_type.unwrap_or("resolutionreq");
    let ptype = match msg {
        "resolutionrep" => 2_u8,
        "registrationreq" => 3_u8,
        "registrationrep" => 4_u8,
        "purgereq" => 5_u8,
        "trafficind" => 8_u8,
        _ => 1_u8, // Resolution Request
    };

    let nbma_ip = spec.nbma.unwrap_or(ctx.src_ip);
    let proto_ip = spec.proto_addr.unwrap_or(ctx.src_ip);
    let nbma_bytes = ip_octets(nbma_ip);
    let proto_bytes = ip_octets(proto_ip);
    let dst_bytes = if proto_ip.is_ipv4() == ctx.dst_ip.is_ipv4() {
        ip_octets(ctx.dst_ip)
    } else if proto_ip.is_ipv6() {
        alloc::vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
    } else {
        alloc::vec![10, 0, 0, 2]
    };

    let afn: u16 = if nbma_ip.is_ipv6() { 2 } else { 1 };
    let pro: u16 = if proto_ip.is_ipv6() { 0x86DD } else { 0x0800 };
    let req_id = spec.req_id.unwrap_or(1);
    let plen_bits: u8 = if proto_ip.is_ipv6() { 128 } else { 32 };
    let shtl = nbma_bytes.len() as u8;
    let proto_len = proto_bytes.len() as u8;

    let mut nhrp = Vec::with_capacity(80 + payload.len());
    // 20-byte RFC 2332 Fixed Header
    nhrp.extend_from_slice(&afn.to_be_bytes());
    nhrp.extend_from_slice(&pro.to_be_bytes());
    nhrp.extend_from_slice(&[0u8; 5]); // Protocol Snap
    nhrp.push(255); // Hop Count
    nhrp.extend_from_slice(&0_u16.to_be_bytes()); // Packet Size placeholder
    nhrp.extend_from_slice(&0_u16.to_be_bytes()); // Checksum placeholder
    nhrp.extend_from_slice(&0_u16.to_be_bytes()); // Extension Offset
    nhrp.push(1); // Version 1
    nhrp.push(ptype);
    nhrp.push(shtl);
    nhrp.push(0); // SSTL = 0

    // Common Mandatory Header
    nhrp.push(proto_len); // Source Protocol Address Length
    nhrp.push(proto_len); // Destination Protocol Address Length
    let flags: u16 = if matches!(ptype, 1..=4) {
        0x8000
    } else {
        0x0000
    };
    nhrp.extend_from_slice(&flags.to_be_bytes());
    nhrp.extend_from_slice(&req_id.to_be_bytes());
    nhrp.extend_from_slice(&nbma_bytes);
    nhrp.extend_from_slice(&proto_bytes);
    nhrp.extend_from_slice(&dst_bytes);

    if ptype == 8 {
        if payload.is_empty() {
            nhrp.extend_from_slice(&super::gre::default_gre_inner_packet(pro));
        } else {
            nhrp.extend_from_slice(payload);
        }
    } else {
        // CIE Entry (12 bytes fixed + client NBMA + client protocol address)
        nhrp.push(0); // Code: Success
        nhrp.push(plen_bits);
        nhrp.extend_from_slice(&0_u16.to_be_bytes()); // Unused
        nhrp.extend_from_slice(&1500_u16.to_be_bytes()); // MTU
        nhrp.extend_from_slice(&600_u16.to_be_bytes()); // Holding Time
        nhrp.push(shtl);
        nhrp.push(0); // Client NBMA subaddr len
        nhrp.push(proto_len);
        nhrp.push(0); // Preference
        nhrp.extend_from_slice(&nbma_bytes);
        nhrp.extend_from_slice(&proto_bytes);
        if !payload.is_empty() {
            nhrp.extend_from_slice(payload);
        }
    }

    let pktsz = u16::try_from(nhrp.len()).unwrap_or(u16::MAX).to_be_bytes();
    nhrp[10] = pktsz[0];
    nhrp[11] = pktsz[1];

    let mut csum = internet_checksum(&[&nhrp]);
    if ctx.l4.bad_checksum {
        csum ^= 0x0001;
    }
    let csum_bytes = csum.to_be_bytes();
    nhrp[12] = csum_bytes[0];
    nhrp[13] = csum_bytes[1];

    if spec.direct_ip {
        (nhrp, 54)
    } else {
        let mut gre = Vec::with_capacity(4 + nhrp.len());
        gre.extend_from_slice(&[0x00, 0x00, 0x20, 0x01]);
        gre.extend_from_slice(&nhrp);
        (gre, 47)
    }
}
