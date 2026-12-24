//! Media Independent Network Transport (MINT) (`mint`) reverse decompiler.
//!
//! Standard: Motorola/Extreme MINT (UDP `24576`/`24577`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, sd};
use alloc::string::String;
use core::fmt::Write as _;

/// Default 8-byte zero control field.
const DEFAULT_CTRL: &[u8] = &[0; 8];

/// Attempts to dissect a `mint` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mint(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let mut t = String::from("mint");
    push_if(&mut t, "hdrunk1", *payload.first()?, 0);
    push_if(&mut t, "mintttl", *payload.get(1)?, 1);
    push_if(&mut t, "hdrunk2", c_be_u16(payload, 2)?, 1);
    push_if(&mut t, "dstid", c_be_u32(payload, 4)?, 0x1122_3344);
    push_if(&mut t, "srcid", c_be_u32(payload, 8)?, 0x5566_7788);

    let end = if payload.len() >= 16 {
        push_if(&mut t, "mdstport", c_be_u16(payload, 12)?, 0);
        push_if(&mut t, "msrcport", c_be_u16(payload, 14)?, 0);
        let ctrl = payload.get(16..)?;
        if ctrl != DEFAULT_CTRL {
            let _ = write!(t, " ctrl \"{}\"", bytes_to_hex_lower(ctrl));
        }
        payload.len()
    } else {
        12
    };

    Some(sd(
        Protocol::Mint,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
