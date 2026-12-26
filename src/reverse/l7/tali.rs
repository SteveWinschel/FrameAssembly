//! Transport Adapter Layer Interface (RFC 3094) (`tali`) reverse decompiler.
//!
//! Standard: RFC 3094 (Tekelec's Transport Adapter Layer Interface).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `tali` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tali(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 {
        return None;
    }
    let sync_b = payload.get(..4)?;
    let op_b = payload.get(4..8)?;
    if !sync_b.iter().all(|b| b.is_ascii_graphic()) || !op_b.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let sync = core::str::from_utf8(sync_b).ok()?;
    let opcode = core::str::from_utf8(op_b).ok()?;
    let msulen = c_le_u16(payload, 8)?;
    let data = payload.get(10..)?;
    let default_len = u16::try_from(data.len()).unwrap_or(u16::MAX);

    let mut tokens = String::from("tali");
    push_str_if(&mut tokens, "sync", sync, "TALI");
    push_str_if(&mut tokens, "opcode", opcode, "test");
    push_if(&mut tokens, "msulen", msulen, default_len);
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Tali,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
