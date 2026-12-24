//! AllJoyn Reliable Datagram Protocol (ARDP) (`ardp`) reverse decompiler.
//!
//! Standard: AllSeen Alliance AllJoyn ARDP Spec (UDP/TCP 9955).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `ardp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ardp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 22 {
        return None;
    }
    let flags = *payload.first()?;
    let hdrlen = *payload.get(1)?;
    let datalen = c_be_u16(payload, 2)?;
    let seqno = c_be_u32(payload, 4)?;
    let ackno = c_be_u32(payload, 8)?;
    let ttlval = c_be_u32(payload, 12)?;
    let fcsbuf = c_be_u16(payload, 16)?;
    let mut tokens = String::from("ardp");
    push_hex(&mut tokens, "flags", u64::from(flags), 0, 2);
    push_if(&mut tokens, "hdrlen", hdrlen, 1);
    push_if(&mut tokens, "datalen", datalen, 0);
    push_if(&mut tokens, "seqno", seqno, 0);
    push_if(&mut tokens, "ackno", ackno, 0);
    push_if(&mut tokens, "ttlval", ttlval, 0);
    push_if(&mut tokens, "fcsbuf", fcsbuf, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Ardp,
        tokens,
        residual_payload: payload.get(22..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
