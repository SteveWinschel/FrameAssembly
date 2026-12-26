//! SEL Fast Meter Protocol (`selfm`) reverse decompiler.
//!
//! Standard: Schweitzer Engineering Laboratories SEL Fast Message Protocol (Wireshark packet-selfm.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if};

/// Default 7-byte zero SEL Fast Message payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 7];

/// Attempts to dissect a `selfm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_selfm(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 {
        return None;
    }
    let msgtype = c_be_u16(payload, 0)?;
    if !(0xA500..=0xA5FF).contains(&msgtype) {
        return None;
    }
    let length = *payload.get(2)?;
    let funccode = *payload.get(3)?;
    let padbyte = *payload.get(4)?;
    let data_end = payload.len().checked_sub(2)?;
    let data = payload.get(5..data_end)?;
    let checksum = c_be_u16(payload, data_end)?;
    let default_len = u8::try_from(payload.len()).unwrap_or(u8::MAX);

    let mut tokens = String::from("selfm");
    push_hex(&mut tokens, "msgtype", u64::from(msgtype), 0xA546, 4);
    push_if(&mut tokens, "length", length, default_len);
    push_if(&mut tokens, "funccode", funccode, 0);
    push_if(&mut tokens, "padbyte", padbyte, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0, 4);

    Some(ProtocolDissection {
        protocol: Protocol::Selfm,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
