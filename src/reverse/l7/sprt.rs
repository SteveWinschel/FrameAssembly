//! ITU-T V.150.1 Simple Packet Relay Transport (SPRT) (`sprt`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation V.150.1 (SPRT).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 2-byte zero relay payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0x00, 0x00];

/// Attempts to dissect a `sprt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sprt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    if (b0 & 0x80) != 0 || (b1 & 0x80) != 0 {
        return None;
    }
    let tc_sn = c_be_u16(payload, 2)?;
    let b4 = *payload.get(4)?;
    let b5 = *payload.get(5)?;
    if (b4 & 0x3F) != 0 || b5 != 0 {
        return None;
    }
    let tchan = (tc_sn >> 14) as u8;
    let seqno = tc_sn & 0x3FFF;
    let noa = (b4 >> 6) & 0x03;
    let data = payload.get(6..)?;

    let mut tokens = String::from("sprt");
    push_if(&mut tokens, "ssid", b0 & 0x7F, 0);
    push_if(&mut tokens, "pt", b1 & 0x7F, 1);
    push_if(&mut tokens, "tchan", tchan, 0);
    push_if(&mut tokens, "seqno", seqno, 1);
    push_if(&mut tokens, "noa", noa, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Sprt,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
