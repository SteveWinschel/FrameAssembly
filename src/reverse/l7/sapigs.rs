//! SAP Internet Graphic Server (SAP IGS) (`sapigs`) reverse decompiler.
//!
//! Standard: SAP Internet Graphic Server (IGS) Binary Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads a NUL-padded UTF-8 string field safely.
fn read_fixed_str(slice: &[u8]) -> Option<&str> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    core::str::from_utf8(slice.get(..end)?).ok()
}

/// Attempts to dissect a `sapigs` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sapigs(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 196 {
        return None;
    }
    let ni_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let end = 4usize.checked_add(ni_len)?;
    let body = payload.get(4..end)?;
    if body.len() < 192 || body.starts_with(b"NI_PING") || body.starts_with(b"NI_PONG") {
        return None;
    }

    let function = read_fixed_str(body.get(0..32)?)?;
    let listener = read_fixed_str(body.get(32..64)?)?;
    let hostname = read_fixed_str(body.get(64..145)?)?;
    let igsid = read_fixed_str(body.get(145..149)?)?;
    let pcodepage = c_be_u32(body, 149)?;
    let codepage = c_be_u32(body, 153)?;
    let mode = *body.get(157)?;
    let returncode = c_be_u32(body, 158)?;
    let tables = c_be_u32(body, 162)?;
    let raw_data = body.get(192..)?;
    let data = core::str::from_utf8(raw_data).ok()?;

    let mut tokens = String::from("sapigs");
    push_str_if(&mut tokens, "function", function, "ADM:STAT");
    push_str_if(&mut tokens, "listener", listener, "");
    push_str_if(&mut tokens, "hostname", hostname, "");
    push_str_if(&mut tokens, "igsid", igsid, "");
    push_if(&mut tokens, "pcodepage", pcodepage, 0);
    push_if(&mut tokens, "codepage", codepage, 0);
    push_if(&mut tokens, "mode", mode, 0);
    push_if(&mut tokens, "returncode", returncode, 0);
    push_if(&mut tokens, "tables", tables, 0);
    if !raw_data.is_empty() && raw_data.iter().all(|&b| b == 0) {
        push_if(&mut tokens, "nilength", ni_len as u32, 192);
    } else if !data.is_empty() {
        push_str_if(&mut tokens, "data", data, "");
    } else if ni_len != 192 {
        push_if(&mut tokens, "nilength", ni_len as u32, 192);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Sapigs,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
