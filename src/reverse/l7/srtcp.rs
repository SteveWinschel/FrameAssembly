//! Secure RTCP (RFC 3711 SRTCP) (`srtcp`) reverse decompiler.
//!
//! Standard: RFC 3711 (The Secure Real-time Transport Protocol - SRTCP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 28-byte RTCP Sender Report prefix preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[
    0x80, 0xC8, 0x00, 0x06, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 10-byte HMAC-SHA1 authentication tag preserved in `DEFAULT_BODY`.
const DEFAULT_TAG: &[u8] = &[0u8; 10];

/// Attempts to dissect a `srtcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_srtcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::srtcp::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Srtcp,
            tokens: String::from("srtcp"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    if payload.len() < 14 {
        return None;
    }
    let tag_off = payload.len().checked_sub(10)?;
    let authtag = payload.get(tag_off..)?;
    let data_end = if payload.len() >= 18
        && payload.first().is_some_and(|b| (b >> 6) == 2)
        && let Some(wlen) = c_be_u16(payload, 2)
        && let Some(rtcp_len) = usize::from(wlen)
            .checked_add(1)
            .and_then(|w| w.checked_mul(4))
        && rtcp_len.checked_add(4).is_some_and(|end| end <= tag_off)
    {
        rtcp_len
    } else {
        tag_off.checked_sub(4)?
    };
    let data = payload.get(..data_end)?;
    let e_idx = c_be_u32(payload, data_end)?;
    let encrypted = (e_idx & 0x8000_0000) != 0;
    let index = e_idx & 0x7FFF_FFFF;
    let mki = payload.get(data_end.checked_add(4)?..tag_off)?;

    let mut tokens = String::from("srtcp");
    push_bool_if(&mut tokens, "encrypted", encrypted, false);
    push_if(&mut tokens, "index", index, 0);
    push_bytes_if(&mut tokens, "mki", mki, &[]);
    push_bytes_if(&mut tokens, "authtag", authtag, DEFAULT_TAG);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Srtcp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
