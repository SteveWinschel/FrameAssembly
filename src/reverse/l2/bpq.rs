//! Amateur Radio BPQ AX.25 over Ethernet (0x08FF) (`bpq`) reverse decompiler.
//!
//! Standard: G8BPQ Ethernet AX.25 (EtherType 0x08FF).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u16;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Decodes a 6-byte AX.25 shifted callsign, trimming trailing spaces.
fn decode_call(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(6);
    for &b in bytes {
        let ch = b >> 1;
        if (0x20..=0x7E).contains(&ch) {
            out.push(char::from(ch));
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Attempts to dissect a `bpq` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bpq(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::bpq::DEFAULT_BODY;
    if payload.len() < 18 {
        return None;
    }
    let bpqlen = c_le_u16(payload, 0)?;
    let dstcall = decode_call(payload.get(2..8)?);
    let srccall = decode_call(payload.get(9..15)?);
    let ctrl = *payload.get(16)?;
    let axpid = *payload.get(17)?;
    let mut tokens = String::from("bpq");
    push_if(&mut tokens, "bpqlen", bpqlen, 16);
    push_str_if(&mut tokens, "dstcall", &dstcall, "APRS");
    push_str_if(&mut tokens, "srccall", &srccall, "N0CALL");
    push_if(&mut tokens, "ctrl", ctrl, 0x03);
    push_if(&mut tokens, "axpid", axpid, 0xF0);
    let resid_start =
        if payload.len() >= def.len() && payload.get(18..def.len()) == def.get(18..def.len()) {
            def.len()
        } else {
            18usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Bpq,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
