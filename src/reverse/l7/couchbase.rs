//! Couchbase Binary Protocol (Memcached Extended) (`couchbase`) reverse decompiler.
//!
//! Standard: Couchbase Server Data Service Binary Protocol (TCP 11210).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `couchbase` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_couchbase(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let magic = *payload.first()?;
    if !matches!(magic, 0x80 | 0x81 | 0x08 | 0x18) {
        return None;
    }
    let opcode = *payload.get(1)?;
    let (frame_ext_len, key_len) = if matches!(magic, 0x08 | 0x18) {
        (usize::from(*payload.get(2)?), usize::from(*payload.get(3)?))
    } else {
        (0usize, usize::from(c_be_u16(payload, 2)?))
    };
    let extras_len = usize::from(*payload.get(4)?);
    let datatype = *payload.get(5)?;
    let vb_or_status = c_be_u16(payload, 6)?;
    let body_len = c_be_u32(payload, 8)?;
    let opaque = c_be_u32(payload, 12)?;
    let cas = c_be_u64(payload, 16)?;

    let avail = payload.len().checked_sub(24)?;
    let body_usize = usize::try_from(body_len).ok()?;
    let (body, residual, bodylen_override) = if body_usize <= avail {
        (
            payload.get(24..24usize.checked_add(body_usize)?)?,
            payload.get(24usize.checked_add(body_usize)?..)?,
            false,
        )
    } else {
        (payload.get(24..)?, &[][..], true)
    };

    let mut pos = extras_len.min(body.len());
    let extras = body.get(..pos)?;
    let key_end = pos.checked_add(frame_ext_len)?.checked_add(key_len)?;
    let (key, value, keylen_override) = if key_end <= body.len() {
        let k_start = pos.checked_add(frame_ext_len)?;
        (body.get(k_start..key_end)?, body.get(key_end..)?, false)
    } else {
        pos = pos.checked_add(frame_ext_len)?.min(body.len());
        (body.get(pos..)?, &[][..], true)
    };

    let key_str = core::str::from_utf8(key).ok()?;
    let mut tokens = String::from("couchbase");
    push_hex(&mut tokens, "magic", u64::from(magic), 0x80, 2);
    push_hex(&mut tokens, "opcode", u64::from(opcode), 0, 2);
    push_str_if(&mut tokens, "keyname", key_str, "foo");
    push_bytes_if(&mut tokens, "valuebytes", value, &[]);
    if extras.len() == 8 && matches!(opcode, 0x01..=0x03) {
        let docflags = c_be_u32(extras, 0)?;
        let expiration = c_be_u32(extras, 4)?;
        push_if(&mut tokens, "docflags", docflags, 0);
        push_if(&mut tokens, "expiration", expiration, 0);
    } else {
        push_bytes_if(&mut tokens, "extrashex", extras, &[]);
    }
    push_if(&mut tokens, "datatype", datatype, 0);
    if matches!(magic, 0x81 | 0x18) {
        push_if(&mut tokens, "statuscode", vb_or_status, 0);
    } else {
        push_if(&mut tokens, "vbucket", vb_or_status, 0);
    }
    push_if(&mut tokens, "opaque", opaque, 1);
    push_if(&mut tokens, "cas", cas, 0);
    if keylen_override {
        push_if(&mut tokens, "keylen", key_len as u16, key.len() as u16);
    }
    if bodylen_override {
        push_if(&mut tokens, "bodylen", body_len, body.len() as u32);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Couchbase,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
