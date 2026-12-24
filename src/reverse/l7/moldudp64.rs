//! Nasdaq MoldUDP64 (`moldudp64`) reverse decompiler.
//!
//! Standard: Nasdaq MoldUDP64 Dissemination Specification v1.00.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `moldudp64` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_moldudp64(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let session = core::str::from_utf8(payload.get(..10)?)
        .ok()?
        .trim_end_matches(' ');
    let seqnum = c_be_u64(payload, 10)?;
    let count = c_be_u16(payload, 18)?;
    let mut tokens = String::from("moldudp64");
    push_str_if(&mut tokens, "session", session, "SESSION001");
    push_if(&mut tokens, "seqnum", seqnum, 1);

    let mut end = 20usize;
    if count == 1 && payload.len() >= 22 {
        let mlen = usize::from(c_be_u16(payload, 20)?);
        let mend = 22usize.checked_add(mlen)?;
        if mend <= payload.len() {
            let msgdata = payload.get(22..mend)?;
            push_bytes_if(&mut tokens, "msgdata", msgdata, &[]);
            end = mend;
        } else {
            push_if(&mut tokens, "count", count, 0);
        }
    } else {
        push_if(&mut tokens, "count", count, 0);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Moldudp64,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
