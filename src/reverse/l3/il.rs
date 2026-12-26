//! Plan 9 IL Transport Protocol (`il`) reverse decompiler.
//!
//! Standard: Presotto & Winterbottom, Plan 9 IL (IANA 40).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `il` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_il(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::il::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    let checksum = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    let iltype = *body.get(2)?;
    let special = *body.get(3)?;
    if iltype > 6 {
        return None;
    }
    let ilsrc = u16::from_be_bytes(body.get(4..6)?.try_into().ok()?);
    let ildst = u16::from_be_bytes(body.get(6..8)?.try_into().ok()?);
    let ilid = u32::from_be_bytes(body.get(8..12)?.try_into().ok()?);

    let mut tokens = String::from("il");
    push_if(&mut tokens, "checksum", checksum, 0);
    push_if(&mut tokens, "iltype", iltype, 0);
    push_if(&mut tokens, "special", special, 0);
    push_if(&mut tokens, "ilsrc", ilsrc, 0);
    push_if(&mut tokens, "ildst", ildst, 1);
    push_if(&mut tokens, "ilid", ilid, 1);
    let res_start = if payload.len() >= 16 {
        let ilack = u32::from_be_bytes(payload.get(12..16)?.try_into().ok()?);
        let _ = write!(tokens, " ilack {ilack}");
        16
    } else {
        def.len()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Il,
        tokens,
        residual_payload: payload.get(res_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
