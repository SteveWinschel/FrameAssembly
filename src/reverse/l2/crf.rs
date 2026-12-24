//! IEEE 1722 Clock Reference Format (`crf`) reverse decompiler.
//!
//! Standard: IEEE 1722-2016 Clause 10 (AVTP subtype 0x04).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `crf` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_crf(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::crf::DEFAULT_BODY;
    if payload.len() < 20 || payload.first().copied() != Some(0x04) {
        return None;
    }
    let crf_type = *payload.get(3)?;
    let crflen = c_be_u16(payload, 16)?;
    let mut tokens = String::from("crf");
    push_if(&mut tokens, "type", crf_type, 0);
    push_if(&mut tokens, "crflen", crflen, 8);
    let resid_start = if payload.len() >= def.len()
        && payload.get(1..3) == def.get(1..3)
        && payload.get(4..16) == def.get(4..16)
        && payload.get(18..def.len()) == def.get(18..def.len())
    {
        def.len()
    } else {
        20usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Crf,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
