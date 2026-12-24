//! Dynamic Link Exchange Protocol (DLEP) (`dlep`) reverse decompiler.
//!
//! Standard: RFC 8175.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{push_if, push_mac_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `dlep` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dlep(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.get(..4) != Some(b"DLEP") {
        return None;
    }
    let msgtype = c_be_u16(payload, 4)?;
    let ilen = usize::from(c_be_u16(payload, 6)?);
    let end = 8usize.checked_add(ilen)?.min(payload.len());
    let mut tokens = String::from("dlep");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    let mut pos = 8usize;
    while pos + 4 <= end {
        let t = c_be_u16(payload, pos)?;
        let l = usize::from(c_be_u16(payload, pos + 2)?);
        pos += 4;
        let val = payload.get(pos..pos.checked_add(l)?)?;
        match t {
            4 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "peer", s, "");
                }
            }
            5 if val.len() == 4 => push_if(&mut tokens, "interval", c_be_u32(val, 0)?, 5000),
            6 if val.len() == 6 => push_mac_if(
                &mut tokens,
                "macaddr",
                [val[0], val[1], val[2], val[3], val[4], val[5]],
                [0; 6],
            ),
            14 if val.len() == 8 => push_if(&mut tokens, "mdr", c_be_u64(val, 0)?, 0),
            16 if val.len() == 8 => push_if(&mut tokens, "latency", c_be_u64(val, 0)?, 0),
            _ => {}
        }
        pos += l;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Dlep,
        tokens,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
