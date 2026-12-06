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
fn decode_addr(b: &[u8], off: usize, len: usize) -> Option<IpAddr> {
    match len {
        4 if off.checked_add(4).is_some_and(|e| e <= b.len()) => Some(IpAddr::V4(ipv4_at(b, off))),
        16 if off.checked_add(16).is_some_and(|e| e <= b.len()) => {
            Some(IpAddr::V6(ipv6_at(b, off)))
        }
        _ => None,
    }
}

/// Core bounds-checked RFC 2332 NHRP packet decompiler shared by GRE and direct-IP paths.
fn dissect_nhrp_inner(
    b: &[u8],
    direct_ip: bool,
    src_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    if b.len() < 28 || b[16] != 1 {
        return None;
    }
    let afn = be_u16(b, 0);
    let pro = be_u16(b, 2);
    if !matches!(afn, 1 | 2) || !matches!(pro, 0x0800 | 0x86DD) {
        return None;
    }
    let pktsz = usize::from(be_u16(b, 10));
    if pktsz < 28 || pktsz > b.len() {
        return None;
    }
    let ptype = b[17];
    let msg = match ptype {
        1 => "resolutionreq",
        2 => "resolutionrep",
        3 => "registrationreq",
        4 => "registrationrep",
        5 => "purgereq",
        8 => "trafficind",
        _ => return None,
    };

    let shtl = usize::from(b[18] & 0x3F);
    let sstl = usize::from(b[19] & 0x3F);
    let src_plen = usize::from(b[20]);
    let dst_plen = usize::from(b[21]);
    let req_id = be_u32(b, 24);

    let mut pos = 28usize;
    let mandatory_end = pos
        .checked_add(shtl)?
        .checked_add(sstl)?
        .checked_add(src_plen)?
        .checked_add(dst_plen)?;
    if mandatory_end > pktsz {
        return None;
    }

    let nbma = decode_addr(b, pos, shtl);
    pos += shtl + sstl;
    let proto_addr = decode_addr(b, pos, src_plen);
    pos += src_plen + dst_plen;

    let rem = if ptype == 8 {
        let inner = b.get(pos..pktsz).unwrap_or(&[]);
        let default_inner = crate::builders::l3::gre::default_gre_inner_packet(pro);
        if inner == default_inner.as_slice() {
            b.get(pktsz..).unwrap_or(&[]).to_vec()
        } else {
            b.get(pos..).unwrap_or(&[]).to_vec()
        }
    } else {
        if pos + 12 <= pktsz {
            let c_shtl = usize::from(*b.get(pos + 8)? & 0x3F);
            let c_sstl = usize::from(*b.get(pos + 9)? & 0x3F);
            let c_plen = usize::from(*b.get(pos + 10)?);
            let cie_end = pos
                .checked_add(12)?
                .checked_add(c_shtl)?
                .checked_add(c_sstl)?
                .checked_add(c_plen)?;
            if cie_end <= pktsz {
                pos = cie_end;
            }
        }
        b.get(pos..).unwrap_or(&[]).to_vec()
    };

    let mut t = String::from("nhrp");
    if msg != "resolutionreq" {
        t.push(' ');
        t.push_str(msg);
    }
    if direct_ip {
        t.push_str(" directip");
    }
    push_if(&mut t, "reqid", req_id, 1);
    let default_ip = src_ip.unwrap_or(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    if let Some(n) = nbma {
        push_ip_if(&mut t, "nbma", n, default_ip);
    }
    if let Some(p) = proto_addr {
        push_ip_if(&mut t, "protoaddr", p, default_ip);
    }

    Some(sd(Protocol::Nhrp, t, rem))
}

/// Decompiles Cisco DMVPN NHRP encapsulated inside GRE (`gre_proto = 0x2001`, flags `0`) on IP `47`.
pub(crate) fn dissect_nhrp_gre(b: &[u8], src_ip: Option<IpAddr>) -> Option<ProtocolDissection> {
    if b.len() < 4 || be_u16(b, 0) != 0 || be_u16(b, 2) != 0x2001 {
        return None;
    }
    dissect_nhrp_inner(b.get(4..)?, false, src_ip)
}

/// Decompiles direct IP-encapsulated NHRP (IP protocol `54`, emitting `directip`).
pub(crate) fn dissect_nhrp_direct(b: &[u8], src_ip: Option<IpAddr>) -> Option<ProtocolDissection> {
    dissect_nhrp_inner(b, true, src_ip)
}
