//! 3GPP2 A11 Signaling (`a11`) reverse decompiler.
//!
//! Standard: 3GPP2 A.S0009 / RFC 3344.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u64, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `a11` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_a11(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let msgtype = *payload.first()?;
    let b1 = *payload.get(1)?;
    let lifetime = c_be_u16(payload, 2)?;
    let &[h0, h1, h2, h3] = payload.get(4..8)? else {
        return None;
    };
    let &[ha0, ha1, ha2, ha3] = payload.get(8..12)? else {
        return None;
    };
    let &[c0, c1, c2, c3] = payload.get(12..16)? else {
        return None;
    };
    let ident = c_be_u64(payload, 16)?;

    let mut tokens = String::from("a11");
    match msgtype {
        1 => {}
        3 => push_flag_if(&mut tokens, "regrep", true),
        20 => push_flag_if(&mut tokens, "regupd", true),
        22 => push_flag_if(&mut tokens, "regack", true),
        24 => push_flag_if(&mut tokens, "sessupd", true),
        26 => push_flag_if(&mut tokens, "sessack", true),
        _ => return None,
    }
    if matches!(msgtype, 3 | 22 | 26) {
        push_if(&mut tokens, "code", b1, 0);
    } else {
        push_if(&mut tokens, "flags", b1, 0);
    }
    push_if(&mut tokens, "lifetime", lifetime, 600);
    push_ip_if(
        &mut tokens,
        "homeaddr",
        Ipv4Addr::new(h0, h1, h2, h3),
        Ipv4Addr::new(10, 0, 0, 1),
    );
    push_ip_if(
        &mut tokens,
        "homeagent",
        Ipv4Addr::new(ha0, ha1, ha2, ha3),
        Ipv4Addr::new(10, 0, 0, 2),
    );
    push_ip_if(
        &mut tokens,
        "coa",
        Ipv4Addr::new(c0, c1, c2, c3),
        Ipv4Addr::new(10, 0, 0, 1),
    );
    push_if(&mut tokens, "ident", ident, 1);

    Some(ProtocolDissection {
        protocol: Protocol::A11,
        tokens,
        residual_payload: payload.get(24..)?.to_vec(),
        explicit_transport: None,
    })
}
