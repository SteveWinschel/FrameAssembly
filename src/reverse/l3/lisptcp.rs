//! LISP Reliable Transport (TCP) (`lisptcp`) reverse decompiler.
//!
//! Standard: draft-ietf-lisp-pubsub / RFC 9301 LISP Reliable Transport (TCP 4342).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `lisptcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lisptcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let mlen = usize::from(c_be_u16(payload, 2)?);
    if mlen < 12 || mlen > payload.len() || c_be_u32(payload, mlen - 4)? != 0x9FAC_ADE9 {
        return None;
    }
    let msgtype = c_be_u16(payload, 0)?;
    let msgid = c_be_u32(payload, 4)?;
    let mut tokens = String::from("lisptcp");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "msgid", msgid, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Lisptcp,
        tokens,
        residual_payload: payload.get(mlen..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
