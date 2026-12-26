//! IETF ForCES Protocol (`forces`) reverse decompiler.
//!
//! Standard: RFC 5810 Forwarding and Control Element Separation.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `forces` RFC 5810 wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_forces(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let ver_res = *payload.first()?;
    let version = ver_res >> 4;
    if (ver_res & 0x0F) != 0 || version == 0 {
        return None;
    }
    let msgtype = *payload.get(1)?;
    let lenwords = c_be_u16(payload, 2)?;
    let srcid = c_be_u32(payload, 4)?;
    let dstid = c_be_u32(payload, 8)?;
    let correlator = c_be_u64(payload, 12)?;
    let flags = c_be_u32(payload, 20)?;
    let tlvtype = c_be_u16(payload, 24)?;
    let tlvlen = c_be_u16(payload, 26)?;
    if !(1..=16).contains(&msgtype) || lenwords < 6 || tlvlen < 4 {
        return None;
    }
    let tlv_body_len = usize::from(tlvlen.saturating_sub(4));
    let tlv_end = 28usize.checked_add(tlv_body_len)?;
    let (body, residual_off) = if tlv_end <= payload.len() {
        (payload.get(28..tlv_end)?, tlv_end)
    } else {
        (payload.get(28..)?, payload.len())
    };
    let auto_tlv_len = u16::try_from(4usize.saturating_add(body.len())).ok()?;
    let auto_words = u16::try_from(28usize.saturating_add(body.len()).div_ceil(4)).ok()?;

    let mut out = String::from("forces");
    push_if(&mut out, "version", version, 1);
    push_if(&mut out, "msgtype", msgtype, 6);
    if lenwords != auto_words {
        push_if(&mut out, "lenwords", lenwords, auto_words);
    }
    push_if(&mut out, "srcid", srcid, 1);
    push_if(&mut out, "dstid", dstid, 2);
    push_if(&mut out, "correlator", correlator, 1);
    push_if(&mut out, "flags", flags, 0);
    push_if(&mut out, "tlvtype", tlvtype, 1);
    if tlvlen != auto_tlv_len {
        push_if(&mut out, "tlvlen", tlvlen, auto_tlv_len);
    }
    push_bytes_if(&mut out, "body", body, &[]);
    Some(sd(
        Protocol::Forces,
        out,
        payload.get(residual_off..).unwrap_or(&[]).to_vec(),
    ))
}
