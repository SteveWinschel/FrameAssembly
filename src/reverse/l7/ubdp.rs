//! Ubiquiti Discovery Protocol (UBDP) (`ubdp`) reverse decompiler.
//!
//! Standard: Ubiquiti Discovery Protocol v1/v2 (UDP 10001).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `ubdp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ubdp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let version = *payload.first()?;
    if version != 1 && version != 2 {
        return None;
    }
    let command = *payload.get(1)?;
    let size = usize::from(c_be_u16(payload, 2)?);
    let end = 4usize.checked_add(size)?;
    let data = payload.get(4..end)?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("ubdp");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "command", command, 0);
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Ubdp,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
