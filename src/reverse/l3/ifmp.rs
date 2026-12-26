//! Ipsilon Flow Management Protocol (IFMP) (`ifmp`) reverse decompiler.
//!
//! Standard: RFC 1953 (IANA 101).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `ifmp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ifmp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::ifmp::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(4..6) != def.get(4..6) {
        return None;
    }
    let version = *body.first()?;
    let optype = *body.get(1)?;
    let reserved = u16::from_be_bytes(body.get(2..4)?.try_into().ok()?);
    let msglen = u16::from_be_bytes(body.get(6..8)?.try_into().ok()?);
    if optype == 0 || msglen < 8 {
        return None;
    }

    let mut tokens = String::from("ifmp");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "optype", optype, 1);
    push_if(&mut tokens, "reserved", reserved, 0);
    let (res_start, def_msglen) = if msglen >= 12 && payload.len() >= 12 {
        let flowid = u32::from_be_bytes(payload.get(8..12)?.try_into().ok()?);
        push_if(&mut tokens, "msglen", msglen, 12);
        let _ = write!(tokens, " flowid {flowid}");
        (12, 12)
    } else {
        (def.len(), 8)
    };
    if res_start == def.len() {
        push_if(&mut tokens, "msglen", msglen, def_msglen);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ifmp,
        tokens,
        residual_payload: payload.get(res_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
