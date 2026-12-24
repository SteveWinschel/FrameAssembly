//! Teledyne LeCroy VICP (`vicp`) reverse decompiler.
//!
//! Standard: Teledyne LeCroy Virtual Instrument Control Protocol (TCP 1861).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `vicp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vicp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || (payload.first()? & 0x80) == 0 {
        return None;
    }
    let operation = *payload.first()?;
    let version = *payload.get(1)?;
    let sequence = *payload.get(2)?;
    let unused = *payload.get(3)?;
    let length = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    let end = 8usize.checked_add(length)?;
    let data = core::str::from_utf8(payload.get(8..end)?).ok()?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("vicp");
    push_if(&mut tokens, "operation", operation, 0x81);
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "sequence", sequence, 1);
    push_if(&mut tokens, "unused", unused, 0);
    push_str_if(&mut tokens, "data", data, "*IDN?");

    Some(ProtocolDissection {
        protocol: Protocol::Vicp,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
