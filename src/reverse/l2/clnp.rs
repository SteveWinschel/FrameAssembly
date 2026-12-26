//! ISO 8473 Connectionless Network Protocol (CLNP) (`clnp`) reverse decompiler.
//!
//! Standard: ISO/IEC 8473-1 / X.233 / RFC 1070.
//! Accepts both post-LLC stripped slices (`0x81..`) from `reverse::l2::mod` and raw `fe fe 03 81..`.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `clnp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_clnp(payload: &[u8]) -> Option<ProtocolDissection> {
    let b = payload.strip_prefix(&[0xFE, 0xFE, 0x03]).unwrap_or(payload);
    if b.len() < 11 || b.first() != Some(&0x81) {
        return None;
    }
    let hdrlen = *b.get(1)?;
    let ver = *b.get(2)?;
    let lifetime = *b.get(3)?;
    let flags = *b.get(4)?;
    let sp = (flags & 0x80) != 0;
    let moreseg = (flags & 0x40) != 0;
    let er = (flags & 0x20) != 0;
    let pdutype = flags & 0x1F;
    let seglen = c_be_u16(b, 5)?;
    let checksum = c_be_u16(b, 7)?;
    let dlen = usize::from(*b.get(9)?);
    let dend = 10usize.checked_add(dlen)?;
    let dstnsap = b.get(10..dend)?;
    let soff = dend;
    let slen = usize::from(*b.get(soff)?);
    let sstart = soff.checked_add(1)?;
    let send = sstart.checked_add(slen)?;
    let srcnsap = b.get(sstart..send)?;
    let mut pos = send;
    let mut duid = 0u16;
    let mut segoff = 0u16;
    let mut totallen = 0u16;
    if sp && b.len() >= pos + 6 {
        duid = c_be_u16(b, pos)?;
        segoff = c_be_u16(b, pos + 2)?;
        totallen = c_be_u16(b, pos + 4)?;
        pos += 6;
    }
    let mut tokens = String::from("clnp");
    let def_len = (11 + dstnsap.len() + srcnsap.len() + if sp { 6 } else { 0 }) as u8;
    push_if(&mut tokens, "hdrlen", hdrlen, def_len);
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "lifetime", lifetime, 64);
    push_bool_if(&mut tokens, "sp", sp, false);
    push_bool_if(&mut tokens, "moreseg", moreseg, false);
    push_bool_if(&mut tokens, "er", er, false);
    push_hex(&mut tokens, "pdutype", u64::from(pdutype), 0x1C, 2);
    push_if(&mut tokens, "seglen", seglen, u16::from(def_len));
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0, 4);
    push_bytes_if(
        &mut tokens,
        "dstnsap",
        dstnsap,
        &[0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01],
    );
    push_bytes_if(
        &mut tokens,
        "srcnsap",
        srcnsap,
        &[0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02],
    );
    if sp {
        push_if(&mut tokens, "duid", duid, 0);
        push_if(&mut tokens, "segoff", segoff, 0);
        push_if(&mut tokens, "totallen", totallen, u16::from(def_len));
    }
    Some(ProtocolDissection {
        protocol: Protocol::Clnp,
        tokens,
        residual_payload: b.get(pos..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
