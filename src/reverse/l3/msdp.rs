//! Multicast Source Discovery Protocol (MSDP) (`msdp`) reverse decompiler.
//!
//! Standard: RFC 3618.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `msdp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msdp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let msgtype = *payload.first()?;
    let length = usize::from(c_be_u16(payload, 1)?);
    if length < 3 || payload.len() < length {
        return None;
    }
    let mut tokens = String::from("msdp");
    push_if(&mut tokens, "msgtype", msgtype, 4);
    if (msgtype == 1 || msgtype == 3) && length >= 20 {
        let count = *payload.get(3)?;
        let rp = Ipv4Addr::new(
            *payload.get(4)?,
            *payload.get(5)?,
            *payload.get(6)?,
            *payload.get(7)?,
        );
        let plen = *payload.get(11)?;
        let grp = Ipv4Addr::new(
            *payload.get(12)?,
            *payload.get(13)?,
            *payload.get(14)?,
            *payload.get(15)?,
        );
        let src = Ipv4Addr::new(
            *payload.get(16)?,
            *payload.get(17)?,
            *payload.get(18)?,
            *payload.get(19)?,
        );
        push_if(&mut tokens, "entrycount", count, 1);
        push_ip_if(&mut tokens, "rpaddr", rp, Ipv4Addr::new(10, 0, 0, 1));
        push_if(&mut tokens, "prefixlen", plen, 32);
        push_ip_if(&mut tokens, "groupaddr", grp, Ipv4Addr::new(239, 0, 0, 1));
        push_ip_if(&mut tokens, "sourceaddr", src, Ipv4Addr::new(10, 0, 0, 10));
    } else if msgtype == 5 && length >= 5 {
        push_if(&mut tokens, "errcode", *payload.get(3)?, 0);
        push_if(&mut tokens, "errsubcode", *payload.get(4)?, 0);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Msdp,
        tokens,
        residual_payload: payload.get(length..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
