//! IP Mobility Minimal Encapsulation (RFC 2004) (`mobile`) reverse decompiler.
//!
//! Standard: RFC 2004 (IANA 55).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};

/// Attempts to dissect a `mobile` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mobile(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let proto = *payload.first()?;
    let b1 = *payload.get(1)?;
    let srcpresent = (b1 & 0x80) != 0;
    let reserved = b1 & 0x7F;
    let hdr_len = if srcpresent { 12usize } else { 8usize };
    if payload.len() < hdr_len {
        return None;
    }
    let wire_csum = c_be_u16(payload, 2)?;
    let mut tmp = payload.get(..hdr_len)?.to_vec();
    tmp[2] = 0;
    tmp[3] = 0;
    let calc_csum = crate::builders::carriers::internet_checksum(&tmp);
    let dst_b: [u8; 4] = payload.get(4..8)?.try_into().ok()?;
    let origdst = Ipv4Addr::from(dst_b);
    let mut tokens = String::from("mobile");
    push_if(&mut tokens, "proto", proto, 17);
    push_bool_if(&mut tokens, "srcpresent", srcpresent, false);
    push_if(&mut tokens, "reserved", reserved, 0);
    if wire_csum != calc_csum && wire_csum != 0 {
        push_if(&mut tokens, "checksum", wire_csum, 0);
    }
    push_ip_if(&mut tokens, "origdst", origdst, Ipv4Addr::new(10, 0, 0, 2));
    if srcpresent {
        let src_b: [u8; 4] = payload.get(8..12)?.try_into().ok()?;
        let origsrc = Ipv4Addr::from(src_b);
        push_ip_if(&mut tokens, "origsrc", origsrc, Ipv4Addr::new(10, 0, 0, 1));
    }
    Some(ProtocolDissection {
        protocol: Protocol::Mobile,
        tokens,
        residual_payload: payload.get(hdr_len..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
