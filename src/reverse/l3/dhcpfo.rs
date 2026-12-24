//! DHCP Failover Protocol (`dhcpfo`) reverse decompiler.
//!
//! Standard: draft-ietf-dhc-failover-12 (IANA TCP 647).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `dhcpfo` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dhcpfo(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let length = usize::from(c_be_u16(payload, 0)?);
    if length < 12 || payload.len() < length {
        return None;
    }
    let msgtype = *payload.get(2)?;
    let moff = *payload.get(3)?;
    let timeval = c_be_u32(payload, 4)?;
    let xid = c_be_u32(payload, 8)?;
    let mut tokens = String::from("dhcpfo");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "moff", moff, 12);
    push_if(&mut tokens, "timeval", timeval, 1);
    push_if(&mut tokens, "xid", xid, 1);
    let mut pos = 12usize;
    while pos + 4 <= length {
        let code = c_be_u16(payload, pos)?;
        let olen = usize::from(c_be_u16(payload, pos + 2)?);
        pos += 4;
        let val = payload.get(pos..pos.checked_add(olen)?)?;
        if code == 14 && val.len() == 4 {
            push_if(&mut tokens, "mclt", c_be_u32(val, 0)?, 3600);
        } else if code == 13 && val.len() == 4 {
            push_if(&mut tokens, "maxunacked", c_be_u32(val, 0)?, 10);
        }
        pos += olen;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Dhcpfo,
        tokens,
        residual_payload: payload.get(length..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
