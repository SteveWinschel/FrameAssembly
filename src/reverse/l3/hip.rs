//! Host Identity Protocol v2 (HIP) (`hip`) reverse decompiler.
//!
//! Standard: RFC 7401 / RFC 5770 (UDP 10500).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `hip` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 {
        return None;
    }
    let nexthdr = *payload.first()?;
    let hdrlen = *payload.get(1)?;
    let pkttype = *payload.get(2)?;
    let ver = (*payload.get(3)? >> 4) & 0x0F;
    let controls = c_be_u16(payload, 6)?;
    let shit = payload.get(8..24)?;
    let rhit = payload.get(24..40)?;
    let def = crate::builders::l3::hip::DEFAULT_BODY;
    let mut tokens = String::from("hip");
    push_if(&mut tokens, "nexthdr", nexthdr, 59);
    push_if(&mut tokens, "hdrlen", hdrlen, 4);
    push_if(&mut tokens, "pkttype", pkttype, 1);
    push_if(&mut tokens, "version", ver, 2);
    push_hex(&mut tokens, "controls", u64::from(controls), 0, 4);
    push_bytes_if(&mut tokens, "senderhit", shit, &def[8..24]);
    push_bytes_if(&mut tokens, "receiverhit", rhit, &def[24..40]);
    Some(ProtocolDissection {
        protocol: Protocol::Hip,
        tokens,
        residual_payload: payload.get(40..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
