//! ZRTP Media Path Key Negotiation (RFC 6189) (`zrtp`) reverse decompiler.
//!
//! Standard: RFC 6189 (ZRTP: Media Path Key Agreement for Unicast SRTP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Default 8-byte zero ZRTP message payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Attempts to dissect a `zrtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zrtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::zrtp::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Zrtp,
            tokens: String::from("zrtp"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    if payload.len() < 28 || payload.get(12..14)? != [0x50, 0x5A] {
        return None;
    }
    let b0 = *payload.first()?;
    if (b0 & 0x3F) != 0x10 || payload.get(1) != Some(&0x00) {
        return None;
    }
    let version = (b0 >> 6) & 0x03;
    let sequence = c_be_u16(payload, 2)?;
    let cb = payload.get(4..8)?;
    if !cb.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let cookie = core::str::from_utf8(cb).ok()?;
    let sourceid = c_be_u32(payload, 8)?;
    let mb = payload.get(16..24)?;
    let mtype = core::str::from_utf8(mb).ok()?.trim_end_matches(' ');
    let data_end = payload.len().checked_sub(4)?;
    let data = payload.get(24..data_end)?;

    let mut tokens = String::from("zrtp");
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "sequence", sequence, 1);
    push_str_if(&mut tokens, "cookie", cookie, "ZRTP");
    push_if(&mut tokens, "sourceid", sourceid, 0);
    push_str_if(&mut tokens, "msgtype", mtype, "Ping");
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Zrtp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
