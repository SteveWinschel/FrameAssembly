//! Next Hop Resolution Protocol (RFC 2332) and Cisco DMVPN GRE decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 2332 NHRP (`nhrp`)
//! packets encapsulated inside Cisco DMVPN GRE (`gre_proto = 0x2001` over IP protocol `47`) or
//! carried directly on IP protocol `54` (`directip`). It validates the 20-byte fixed header,
//! packet length, mandatory NBMA/protocol addresses, CIE entries, and traffic-indication inner IP.

use alloc::string::String;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::Protocol;
use crate::reverse::{
    ProtocolDissection, be_u16, be_u32, ipv4_at, ipv6_at, push_if, push_ip_if, sd,
};

/// Decodes a 4-byte IPv4 or 16-byte IPv6 slice into [`IpAddr`] when in bounds.
fn decode_addr(bytes: &[u8], offset: usize, len: usize) -> Option<IpAddr> {
    match len {
        4 if offset.checked_add(4).is_some_and(|end| end <= bytes.len()) => {
            Some(IpAddr::V4(ipv4_at(bytes, offset)))
        }
        16 if offset.checked_add(16).is_some_and(|end| end <= bytes.len()) => {
            Some(IpAddr::V6(ipv6_at(bytes, offset)))
        }
        _ => None,
    }
}

/// Core bounds-checked RFC 2332 NHRP packet decompiler shared by GRE and direct-IP paths.
fn dissect_nhrp_inner(
    bytes: &[u8],
    direct_ip: bool,
    src_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    if bytes.len() < 28 || bytes[16] != 1 {
        return None;
    }
    let afn = be_u16(bytes, 0);
    let pro = be_u16(bytes, 2);
    if !matches!(afn, 1 | 2) || !matches!(pro, 0x0800 | 0x86DD) {
        return None;
    }
    let pktsz = usize::from(be_u16(bytes, 10));
    if pktsz < 28 || pktsz > bytes.len() {
        return None;
    }
    let ptype = bytes[17];
    let msg = match ptype {
        1 => "resolutionreq",
        2 => "resolutionrep",
        3 => "registrationreq",
        4 => "registrationrep",
        5 => "purgereq",
        8 => "trafficind",
        _ => return None,
    };

    let shtl = usize::from(bytes[18] & 0x3F);
    let sstl = usize::from(bytes[19] & 0x3F);
    let src_plen = usize::from(bytes[20]);
    let dst_plen = usize::from(bytes[21]);
    let req_id = be_u32(bytes, 24);

    let mut offset = 28usize;
    let mandatory_end = offset
        .checked_add(shtl)?
        .checked_add(sstl)?
        .checked_add(src_plen)?
        .checked_add(dst_plen)?;
    if mandatory_end > pktsz {
        return None;
    }

    let nbma = decode_addr(bytes, offset, shtl);
    offset += shtl + sstl;
    let proto_addr = decode_addr(bytes, offset, src_plen);
    offset += src_plen + dst_plen;

    let residual = if ptype == 8 {
        let inner = bytes.get(offset..pktsz).unwrap_or(&[]);
        let default_inner = crate::builders::l3::gre::default_gre_inner_packet(pro);
        if inner == default_inner.as_slice() {
            bytes.get(pktsz..).unwrap_or(&[]).to_vec()
        } else {
            bytes.get(offset..).unwrap_or(&[]).to_vec()
        }
    } else {
        if offset + 12 <= pktsz {
            let c_shtl = usize::from(*bytes.get(offset + 8)? & 0x3F);
            let c_sstl = usize::from(*bytes.get(offset + 9)? & 0x3F);
            let c_plen = usize::from(*bytes.get(offset + 10)?);
            let cie_end = offset
                .checked_add(12)?
                .checked_add(c_shtl)?
                .checked_add(c_sstl)?
                .checked_add(c_plen)?;
            if cie_end <= pktsz {
                offset = cie_end;
            }
        }
        bytes.get(offset..).unwrap_or(&[]).to_vec()
    };

    let mut tokens = String::from("nhrp");
    if msg != "resolutionreq" {
        tokens.push(' ');
        tokens.push_str(msg);
    }
    if direct_ip {
        tokens.push_str(" directip");
    }
    push_if(&mut tokens, "reqid", req_id, 1);
    let default_ip = src_ip.unwrap_or(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    if let Some(nbma_addr) = nbma {
        push_ip_if(&mut tokens, "nbma", nbma_addr, default_ip);
    }
    if let Some(addr) = proto_addr {
        push_ip_if(&mut tokens, "protoaddr", addr, default_ip);
    }

    Some(sd(Protocol::Nhrp, tokens, residual))
}

/// Decompiles Cisco DMVPN NHRP encapsulated inside GRE (`gre_proto = 0x2001`, flags `0`) on IP `47`.
pub(crate) fn dissect_nhrp_gre(bytes: &[u8], src_ip: Option<IpAddr>) -> Option<ProtocolDissection> {
    if bytes.len() < 4 || be_u16(bytes, 0) != 0 || be_u16(bytes, 2) != 0x2001 {
        return None;
    }
    dissect_nhrp_inner(bytes.get(4..)?, false, src_ip)
}

/// Decompiles direct IP-encapsulated NHRP (IP protocol `54`, emitting `directip`).
pub(crate) fn dissect_nhrp_direct(
    bytes: &[u8],
    src_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    dissect_nhrp_inner(bytes, true, src_ip)
}
