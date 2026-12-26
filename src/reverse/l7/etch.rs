//! Apache Etch Binary RPC Protocol (`etch`) reverse decompiler.
//!
//! Standard: Apache Etch Wire Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::etch::{DEFAULT_BODY_BYTES, DEFAULT_SIGNATURE};
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `etch` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_etch(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 13 || c_be_u32(payload, 0)? != DEFAULT_SIGNATURE {
        return None;
    }
    let msglength = c_be_u32(payload, 4)?;
    let version = *payload.get(8)?;
    let typecode = c_be_u32(payload, 9)?;
    let rest = payload.get(13..)?;
    let body_len = usize::try_from(msglength.saturating_sub(5))
        .ok()?
        .min(rest.len());
    let body = rest.get(..body_len)?;
    let auto_len = u32::try_from(5usize.saturating_add(body.len())).ok()?;

    let mut out = String::from("etch");
    if msglength != auto_len {
        push_if(&mut out, "msglength", msglength, auto_len);
    }
    push_if(&mut out, "version", version, 3);
    push_hex(&mut out, "typecode", u64::from(typecode), 1, 8);
    if body.is_empty() {
        out.push_str(" body \"\"");
    } else {
        push_bytes_if(&mut out, "body", body, DEFAULT_BODY_BYTES);
    }
    Some(sd(
        Protocol::Etch,
        out,
        rest.get(body_len..).unwrap_or(&[]).to_vec(),
    ))
}
