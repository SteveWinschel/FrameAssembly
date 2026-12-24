//! X.25 over TCP (XOT) (`xot`) reverse decompiler.
//!
//! Standard: RFC 1613 (TCP 1998).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if};

/// Attempts to dissect an `xot` TCP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xot(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 {
        return None;
    }
    let xotver = c_be_u16(payload, 0)?;
    if xotver != 0 {
        return None;
    }
    let xotlen = c_be_u16(payload, 2)?;
    let frame_end = 4usize.checked_add(usize::from(xotlen))?;
    let gfilgn = *payload.get(4)?;
    let lcn = *payload.get(5)?;
    let pti = *payload.get(6)?;
    let cause = payload.get(7).copied().unwrap_or(0);
    let diag = payload.get(8).copied().unwrap_or(0);

    let (extra, residual, len_override) = if frame_end >= 9 && frame_end <= payload.len() {
        (payload.get(9..frame_end)?, payload.get(frame_end..)?, false)
    } else if frame_end == 7 && payload.len() >= 7 {
        (&[][..], payload.get(7..)?, false)
    } else {
        (payload.get(9..)?, &[][..], true)
    };

    let mut tokens = String::from("xot");
    push_hex(&mut tokens, "gfilgn", u64::from(gfilgn), 0x10, 2);
    push_if(&mut tokens, "lcn", lcn, 1);
    push_hex(&mut tokens, "pti", u64::from(pti), 0x13, 2);
    push_if(&mut tokens, "cause", cause, 0);
    push_if(&mut tokens, "diag", diag, 0);
    push_bytes_if(&mut tokens, "x25data", extra, &[]);
    if len_override {
        push_if(&mut tokens, "xotlen", xotlen, (5 + extra.len()) as u16);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Xot,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
