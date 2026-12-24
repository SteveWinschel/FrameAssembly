//! RFC 9458 Oblivious HTTP (`ohttp`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::l7::split_crlf_headers;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Dissects HTTP messages carrying `message/ohttp-req`, `message/ohttp-res`, or `application/ohttp-keys`.
pub(crate) fn dissect_ohttp(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    let (is_resp, is_keys) = if hdrs.contains("Content-Type: application/ohttp-keys") {
        (false, true)
    } else if hdrs.contains("Content-Type: message/ohttp-res") {
        (true, false)
    } else if hdrs.contains("Content-Type: message/ohttp-req") {
        (false, false)
    } else {
        return None;
    };
    if body.len() < 31 {
        return None;
    }
    let keyid = body[0];
    let kem = c_be_u16(body, 1)?;
    let kdf = c_be_u16(body, 3)?;
    let aead = c_be_u16(body, 5)?;
    let enc_end = body.len().checked_sub(24)?;
    let enc = body.get(7..enc_end)?;
    let mut t = String::from("ohttp");
    if is_keys {
        t.push_str(" keyconfig");
    } else if is_resp {
        t.push_str(" response");
    }
    push_if(&mut t, "keyid", keyid, 1);
    push_if(&mut t, "kem", kem, 0x0020);
    push_if(&mut t, "kdf", kdf, 0x0001);
    push_if(&mut t, "aead", aead, 0x0001);
    push_bytes_if(&mut t, "enc", enc, &crate::builders::l7::ohttp::DEFAULT_ENC);
    Some(sd(Protocol::Ohttp, t, alloc::vec::Vec::new()))
}
