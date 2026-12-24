//! Router-port Group Management Protocol (RGMP) (`rgmp`) reverse decompiler.
//!
//! Standard: RFC 3488.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `rgmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rgmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let msgtype = *payload.first()?;
    if !(0xFC..=0xFF).contains(&msgtype) {
        return None;
    }
    let code = *payload.get(1)?;
    let wire_csum = c_be_u16(payload, 2)?;
    let group = Ipv4Addr::new(
        *payload.get(4)?,
        *payload.get(5)?,
        *payload.get(6)?,
        *payload.get(7)?,
    );
    let mut tokens = String::from("rgmp");
    push_hex(&mut tokens, "msgtype", u64::from(msgtype), 0xFF, 2);
    push_if(&mut tokens, "code", code, 0);
    let mut copy = payload.to_vec();
    if let Some(c) = copy.get_mut(2..4) {
        c.copy_from_slice(&[0, 0]);
    }
    let expected = crate::builders::carriers::internet_checksum(&copy);
    if wire_csum != expected {
        push_hex(
            &mut tokens,
            "checksum",
            u64::from(wire_csum),
            u64::from(expected),
            4,
        );
    }
    push_ip_if(&mut tokens, "group", group, Ipv4Addr::UNSPECIFIED);
    Some(ProtocolDissection {
        protocol: Protocol::Rgmp,
        tokens,
        residual_payload: payload.get(8..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
