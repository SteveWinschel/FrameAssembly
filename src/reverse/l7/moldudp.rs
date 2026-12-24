//! Nasdaq MoldUDP (`moldudp`) reverse decompiler.
//!
//! Standard: Nasdaq MoldUDP Dissemination Specification.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `moldudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_moldudp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let session = core::str::from_utf8(payload.get(..10)?)
        .ok()?
        .trim_end_matches(' ');
    let seqnum = c_be_u32(payload, 10)?;
    let count = c_be_u16(payload, 14)?;
    let mut tokens = String::from("moldudp");
    push_str_if(&mut tokens, "session", session, "SESSION001");
    push_if(&mut tokens, "seqnum", seqnum, 1);

    let mut end = 16usize;
    if count == 1 && payload.len() >= 18 {
        let mlen = usize::from(c_be_u16(payload, 16)?);
        let mend = 18usize.checked_add(mlen)?;
        if mend <= payload.len() {
            let msgdata = payload.get(18..mend)?;
            push_bytes_if(&mut tokens, "msgdata", msgdata, &[]);
            end = mend;
        } else {
            push_if(&mut tokens, "count", count, 0);
        }
    } else {
        push_if(&mut tokens, "count", count, 0);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Moldudp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
