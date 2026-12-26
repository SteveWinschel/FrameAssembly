//! Legacy Skype Protocol (`skype`) reverse decompiler.
//!
//! Standard: Legacy Skype wire format (Wireshark packet-skype.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex};

/// Default 1-byte encrypted payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0x0C];

/// Attempts to dissect a `skype` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_skype(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 11 {
        return None;
    }
    let somid = c_be_u16(payload, 0)?;
    let somtype = *payload.get(2)?;
    let iv = c_be_u32(payload, 3)?;
    let crc = c_be_u32(payload, 7)?;
    let data = payload.get(11..)?;

    let mut tokens = String::from("skype");
    push_hex(&mut tokens, "somid", u64::from(somid), 0x0102, 4);
    push_hex(&mut tokens, "somtype", u64::from(somtype), 0x03, 2);
    push_hex(&mut tokens, "iv", u64::from(iv), 0x0405_0607, 8);
    push_hex(&mut tokens, "crc", u64::from(crc), 0x0809_0A0B, 8);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Skype,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
