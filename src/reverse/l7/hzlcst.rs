//! Hazelcast Wire Protocol (`hzlcst`) reverse decompiler.
//!
//! Standard: Hazelcast Binary Wire Protocol Specification (TCP 5701).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::hzlcst::MIN_FRAME_LEN;
use crate::reverse::carriers::{c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect an `hzlcst` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hzlcst(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < MIN_FRAME_LEN {
        return None;
    }
    let keylen = c_be_u32(payload, 0)?;
    let vallen = c_be_u32(payload, 4)?;
    let blockid = c_be_u32(payload, 8)?;
    let threadid = c_be_u32(payload, 12)?;
    let version = *payload.get(16)?;
    let operation = *payload.get(17)?;
    let flags = c_be_u32(payload, 18)?;
    let callid = i64::from_be_bytes(c_be_u64(payload, 22)?.to_be_bytes());
    let resptype = *payload.get(30)?;
    let map_len = usize::from(*payload.get(31)?);
    let map_end = 32usize.checked_add(map_len)?;
    let mapname = core::str::from_utf8(payload.get(32..map_end)?).ok()?;
    let consumed = map_end.max(MIN_FRAME_LEN);
    if map_end < MIN_FRAME_LEN && payload.get(map_end..MIN_FRAME_LEN)?.iter().any(|&b| b != 0) {
        return None;
    }

    let mut out = String::from("hzlcst");
    push_if(&mut out, "keylen", keylen, 0);
    push_if(&mut out, "vallen", vallen, 0);
    push_if(&mut out, "blockid", blockid, 0);
    push_if(&mut out, "threadid", threadid, 0);
    push_if(&mut out, "version", version, 1);
    push_if(&mut out, "operation", operation, 1);
    push_hex(&mut out, "flags", u64::from(flags), 0, 8);
    push_if(&mut out, "callid", callid, 0);
    push_if(&mut out, "resptype", resptype, 0);
    push_str_if(&mut out, "mapname", mapname, "");
    Some(sd(
        Protocol::Hzlcst,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
