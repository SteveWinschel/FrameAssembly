//! Internet Cache Protocol (`icp`) reverse decompiler.
//!
//! Standard: RFC 2186.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `icp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_icp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 21 {
        return None;
    }
    let opcode = *payload.first()?;
    let version = *payload.get(1)?;
    if version != 2 && version != 3 {
        return None;
    }
    let total = usize::from(c_be_u16(payload, 2)?);
    if total < 21 || total > payload.len() {
        return None;
    }
    let reqnum = c_be_u32(payload, 4)?;
    let options = c_be_u32(payload, 8)?;
    let optdata = c_be_u32(payload, 12)?;
    let &[s0, s1, s2, s3] = payload.get(16..20)? else {
        return None;
    };
    let sender = Ipv4Addr::new(s0, s1, s2, s3);
    let rest = payload.get(20..total)?;
    let nul = rest.iter().position(|&b| b == 0)?;
    let url = core::str::from_utf8(rest.get(..nul)?).ok()?;

    let mut tokens = String::from("icp");
    match opcode {
        1 => {}
        2 => push_flag_if(&mut tokens, "hit", true),
        3 => push_flag_if(&mut tokens, "miss", true),
        4 => push_flag_if(&mut tokens, "err", true),
        22 => push_flag_if(&mut tokens, "denied", true),
        other => push_if(&mut tokens, "opcode", other, 1),
    }
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "reqnum", reqnum, 1);
    push_if(&mut tokens, "options", options, 0);
    push_if(&mut tokens, "optdata", optdata, 0);
    push_ip_if(&mut tokens, "sender", sender, Ipv4Addr::new(10, 0, 0, 1));
    push_str_if(&mut tokens, "url", url, "test");
    Some(ProtocolDissection {
        protocol: Protocol::Icp,
        tokens,
        residual_payload: payload.get(20 + nul + 1..)?.to_vec(),
        explicit_transport: None,
    })
}
