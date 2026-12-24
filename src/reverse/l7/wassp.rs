//! Extreme/Enterasys WASSP (`wassp`) reverse decompiler.
//!
//! Standard: Extreme/Enterasys Wireless Access Station Session Protocol (UDP 13907/13910).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default WASSP TLV payload bytes (8 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Attempts to dissect a `wassp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wassp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let length = c_be_u16(payload, 4)?;
    if usize::from(length) > payload.len() {
        return None;
    }
    let version = *payload.first()?;
    let msgtype = *payload.get(1)?;
    let seqnum = c_be_u16(payload, 2)?;
    let data = payload.get(6..)?;

    let mut tokens = String::from("wassp");
    push_if(&mut tokens, "version", version, 3);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    let default_len = if data == DEFAULT_DATA {
        12u16
    } else {
        u16::try_from(6usize.saturating_add(data.len())).unwrap_or(u16::MAX)
    };
    push_if(&mut tokens, "length", length, default_len);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Wassp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
