//! Open Shortest Path First (OSPFv2 RFC 2328 & OSPFv3 RFC 5340) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for Open Shortest Path First
//! (`ospf`, IP protocol `89`) routing protocol packets across both OSPFv2 (24-byte header) and
//! OSPFv3 (16-byte header). It decodes `hello`, `dbd`, `lsr`, `lsu`, and `lsack` message types,
//! `routerid`, `areaid`, `hellointerval`, `priority`, and `deadinterval` into canonical
//! `.frasm` statements.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, be_u32, ipv4_at, push_if, sd, src_v4_or};

/// Decompiles an RFC 2328 / RFC 5340 `ospf` packet (`ip_proto == 89`) into a [`ProtocolDissection`].
pub(crate) fn dissect_ospf(bytes: &[u8], src_ip: Option<IpAddr>) -> ProtocolDissection {
    if bytes.len() < 16 {
        return sd(Protocol::Ospf, String::from("ospf"), bytes.to_vec());
    }
    let version = bytes[0];
    let msg_type = bytes[1];
    let mut tokens = String::from("ospf");
    if let Some(kw) =
        [" hello", " dbd", " lsr", " lsu", " lsack"].get(msg_type.wrapping_sub(1) as usize)
    {
        tokens.push_str(kw);
    }
    push_if(
        &mut tokens,
        "routerid",
        ipv4_at(bytes, 4),
        src_v4_or(src_ip, Ipv4Addr::new(10, 0, 0, 1)),
    );
    push_if(&mut tokens, "areaid", be_u32(bytes, 8), 0);
    let header_len = if version == 3 { 16usize } else { 24usize };
    if bytes.len() < header_len {
        return sd(Protocol::Ospf, tokens, Vec::new());
    }
    let body = &bytes[header_len..];
    let residual = match msg_type {
        1 if version != 3 && body.len() >= 20 => {
            push_if(&mut tokens, "hellointerval", be_u16(body, 4), 10);
            push_if(&mut tokens, "priority", u16::from(body[7]), 1);
            push_if(&mut tokens, "deadinterval", be_u32(body, 8), 40);
            body[20..].to_vec()
        }
        1 if version == 3 && body.len() >= 20 => {
            push_if(&mut tokens, "hellointerval", be_u16(body, 8), 10);
            push_if(&mut tokens, "priority", u16::from(body[4]), 1);
            push_if(&mut tokens, "deadinterval", u32::from(be_u16(body, 10)), 40);
            body[20..].to_vec()
        }
        2 if version == 3 && body.len() >= 12 => {
            push_if(&mut tokens, "deadinterval", be_u32(body, 8), 1);
            body[12..].to_vec()
        }
        2 if body.len() >= 8 => {
            push_if(&mut tokens, "deadinterval", be_u32(body, 4), 1);
            body[8..].to_vec()
        }
        3 if body.len() >= 12 => body[12..].to_vec(),
        4 => {
            let rid = ipv4_at(bytes, 4).octets();
            let def_lsu = crate::builders::l3::ospf::default_ospf_lsu_body(version == 3, rid);
            if body == def_lsu.as_slice() {
                Vec::new()
            } else if body.len() >= 4 {
                body[4..].to_vec()
            } else {
                body.to_vec()
            }
        }
        5 if body.len() >= 20 => {
            push_if(&mut tokens, "hellointerval", be_u16(body, 0), 1);
            body[20..].to_vec()
        }
        _ => body.to_vec(),
    };
    sd(Protocol::Ospf, tokens, residual)
}
