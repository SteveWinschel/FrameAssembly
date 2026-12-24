//! AOL Instant Messenger (OSCAR/FLAP) (`aim`) reverse decompiler.
//!
//! Standard: OSCAR / FLAP Protocol (TCP 5190).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `aim` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_aim(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 || payload[0] != 0x2A || !(1..=5).contains(&payload[1]) {
        return None;
    }
    let channel = payload[1];
    let seqno = c_be_u16(payload, 2)?;
    let datalen = usize::from(c_be_u16(payload, 4)?);
    let end = 6usize.checked_add(datalen)?;
    let body = payload.get(6..end)?;

    let mut t = String::from("aim");
    push_if(&mut t, "channel", channel, 1);
    push_if(&mut t, "seqno", seqno, 0);
    if channel == 1 && body.len() == 4 {
        push_if(&mut t, "version", c_be_u32(body, 0)?, 1);
    } else {
        push_bytes_if(&mut t, "body", body, &[]);
    }
    Some(sd(
        Protocol::Aim,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
