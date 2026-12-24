//! ANSI/NISO Z39.50 Information Retrieval Protocol (`z3950`) reverse decompiler.
//!
//! Standard: ANSI/NISO Z39.50-2003 / ISO 23950 (ASN.1 BER, TCP 210).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bytes_if, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Decodes an unsigned `u32` from big-endian BER integer value bytes.
fn decode_u32_be(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        acc = acc.checked_shl(8)?.checked_add(u32::from(b))?;
    }
    Some(acc)
}

/// Attempts to dissect a `z3950` BER APDU back into canonical `.frasm` tokens.
pub(crate) fn dissect_z3950(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let top_tag = *payload.first()?;
    if !(0x60..=0x7d).contains(&top_tag) {
        return None;
    }
    let (tag, inner, end) = read_der_tlv(payload, 0)?;
    if tag != top_tag {
        return None;
    }

    let mut tokens = String::from("z3950");
    push_if(&mut tokens, "apdu", tag - 0x60, 0);

    let mut pos = 0usize;
    while pos < inner.len() {
        let (ftag, fval, next) = read_der_tlv(inner, pos)?;
        match ftag {
            0x82 => push_str_if(&mut tokens, "refid", core::str::from_utf8(fval).ok()?, ""),
            0x83 => push_bytes_if(&mut tokens, "protoversion", fval, &[0x05, 0xc0]),
            0x84 => push_bytes_if(&mut tokens, "options", fval, &[0x01, 0x00, 0x00]),
            0x85 => push_if(&mut tokens, "prefmsgsize", decode_u32_be(fval)?, 4096),
            0x86 => push_if(&mut tokens, "excrecsize", decode_u32_be(fval)?, 4096),
            0x87 => push_str_if(&mut tokens, "idauth", core::str::from_utf8(fval).ok()?, ""),
            0x88 => push_str_if(&mut tokens, "implid", core::str::from_utf8(fval).ok()?, ""),
            0x89 => push_str_if(
                &mut tokens,
                "implname",
                core::str::from_utf8(fval).ok()?,
                "",
            ),
            0x8a => push_str_if(&mut tokens, "implver", core::str::from_utf8(fval).ok()?, ""),
            0x8b => push_str_if(
                &mut tokens,
                "database",
                core::str::from_utf8(fval).ok()?,
                "",
            ),
            0x8c => push_str_if(
                &mut tokens,
                "querystr",
                core::str::from_utf8(fval).ok()?,
                "",
            ),
            0x8d if !fval.is_empty() => push_if(&mut tokens, "closereason", *fval.first()?, 0),
            _ => {}
        }
        pos = next;
    }

    Some(ProtocolDissection {
        protocol: Protocol::Z3950,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
