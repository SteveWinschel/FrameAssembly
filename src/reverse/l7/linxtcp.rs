//! ENEA LINX over TCP (`linxtcp`) reverse decompiler.
//!
//! Standard: ENEA LINX Open-Source IPC Protocol over TCP (BSD/GPL).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `linxtcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_linxtcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.get(2..4) != Some(&[0u8; 2]) {
        return None;
    }
    let oob = *payload.first()?;
    let msgtype = *payload.get(1)?;
    let version = c_be_u32(payload, 4)?;
    if oob > 1 || !(1..=4).contains(&version) {
        return None;
    }
    let srcaddr = c_be_u32(payload, 8)?;
    let dstaddr = c_be_u32(payload, 12)?;

    let mut out = String::from("linxtcp");
    push_if(&mut out, "oob", oob, 0);
    push_if(&mut out, "version", version, 1);
    push_if(&mut out, "msgtype", msgtype, 0);
    push_if(&mut out, "srcaddr", srcaddr, 0);
    push_if(&mut out, "dstaddr", dstaddr, 0);

    let rest = payload.get(16..)?;
    let consumed = if let Some(&nlen) = rest.first()
        && usize::from(nlen) + 1 == rest.len()
        && let Ok(name) = core::str::from_utf8(rest.get(1..)?)
    {
        push_str_if(&mut out, "rlnhname", name, "");
        payload.len()
    } else {
        16usize
    };
    Some(sd(
        Protocol::Linxtcp,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
