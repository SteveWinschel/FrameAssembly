//! Nasdaq SoupBinTCP 4.0 (`soupbintcp`) reverse decompiler.
//!
//! Standard: Nasdaq SoupBinTCP 4.0 Specification (nasdaqtrader.com).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Decodes a fixed-width space-padded ASCII field.
fn read_fixed_ascii(b: &[u8]) -> Option<&str> {
    Some(core::str::from_utf8(b).ok()?.trim_end_matches(' '))
}

/// Attempts to dissect a `soupbintcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_soupbintcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let pktlen = c_be_u16(payload, 0)?;
    let ptype = *payload.get(2)?;
    if !ptype.is_ascii_graphic() {
        return None;
    }
    let body = payload.get(3..)?;
    let default_len = u16::try_from(1usize.saturating_add(body.len())).unwrap_or(u16::MAX);
    let mut tokens = String::from("soupbintcp");
    push_if(&mut tokens, "pktlen", pktlen, default_len);
    let type_str = core::str::from_utf8(payload.get(2..3)?).ok()?;
    push_str_if(&mut tokens, "pkttype", type_str, "R");

    match (ptype, body.len()) {
        (b'L', 46) => {
            push_str_if(
                &mut tokens,
                "username",
                read_fixed_ascii(body.get(0..6)?)?,
                "",
            );
            push_str_if(
                &mut tokens,
                "password",
                read_fixed_ascii(body.get(6..16)?)?,
                "",
            );
            push_str_if(
                &mut tokens,
                "session",
                read_fixed_ascii(body.get(16..26)?)?,
                "",
            );
            push_str_if(
                &mut tokens,
                "seqnum",
                read_fixed_ascii(body.get(26..46)?)?,
                "",
            );
        }
        (b'A', 30) => {
            push_str_if(
                &mut tokens,
                "session",
                read_fixed_ascii(body.get(0..10)?)?,
                "",
            );
            push_str_if(
                &mut tokens,
                "seqnum",
                read_fixed_ascii(body.get(10..30)?)?,
                "",
            );
        }
        (b'J', 1) => {
            let rc = core::str::from_utf8(body.get(0..1)?).ok()?;
            push_str_if(&mut tokens, "rejectcode", rc, "");
        }
        _ => {
            push_bytes_if(&mut tokens, "data", body, &[]);
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Soupbintcp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
