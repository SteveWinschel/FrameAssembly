//! ITU-T Q.2110 SSCOP over UDP (`sscop`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation Q.2110 (SSCOP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `sscop` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sscop(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let mr_off = payload.len().checked_sub(8)?;
    let last = *payload.last()?;
    if (last & 0x30) != 0 {
        return None;
    }
    let data = payload.get(..mr_off)?;
    let mr = c_be_u32(payload, mr_off)?;
    if mr > 0x00FF_FFFF {
        return None;
    }
    let s: [u8; 3] = payload
        .get(mr_off.checked_add(4)?..mr_off.checked_add(7)?)?
        .try_into()
        .ok()?;
    let seqno = (u32::from(s[0]) << 16) | (u32::from(s[1]) << 8) | u32::from(s[2]);
    let padlen = (last >> 6) & 0x03;
    let pdutype = last & 0x0F;

    let mut tokens = String::from("sscop");
    push_if(&mut tokens, "pdutype", pdutype, 8);
    push_if(&mut tokens, "padlen", padlen, 0);
    push_if(&mut tokens, "seqno", seqno, 0);
    push_if(&mut tokens, "mr", mr, 0);
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Sscop,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
