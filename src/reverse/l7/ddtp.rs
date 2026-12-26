//! Dynamic DNS Tools Protocol (`ddtp`) reverse decompiler.
//!
//! Standard: DDT Dynamic DNS Tools Protocol v4 (UDP 1052).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, sd};

/// Attempts to dissect a `ddtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ddtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let version = c_be_u32(payload, 0)?;
    let encrypt = c_be_u32(payload, 4)?;
    let hostid = c_be_u32(payload, 8)?;
    let msgtype = c_be_u32(payload, 12)?;
    let opcode = c_be_u32(payload, 16)?;
    if version > 2 || encrypt > 2 || !(1..=4).contains(&msgtype) || opcode > 3 {
        return None;
    }
    let ip_b: [u8; 4] = payload.get(20..24)?.try_into().ok()?;
    let ipaddr = Ipv4Addr::from(ip_b);

    let mut t = String::from("ddtp");
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "encrypt", encrypt, 1);
    push_if(&mut t, "hostid", hostid, 1);
    push_if(&mut t, "msgtype", msgtype, 1);
    push_if(&mut t, "opcode", opcode, 1);
    push_ip_if(&mut t, "ipaddr", ipaddr, Ipv4Addr::new(10, 0, 0, 1));

    let mut end = 24usize;
    if let (Some(status), Some(dummy)) = (c_be_u32(payload, 24), c_be_u32(payload, 28))
        && (status != 0 || dummy != 0)
        && status <= 255
    {
        push_if(&mut t, "status", status, 0);
        push_if(&mut t, "dummy", dummy, 0);
        end = 32;
    }
    Some(sd(
        Protocol::Ddtp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
