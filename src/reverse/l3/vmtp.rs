//! Versatile Message Transaction Protocol (VMTP) (`vmtp`) reverse decompiler.
//!
//! Standard: RFC 1045 (IANA 81).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `vmtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vmtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let clientid = c_be_u64(payload, 0)?;
    let transid = c_be_u32(payload, 8)?;
    let dlvrmask = c_be_u32(payload, 12)?;
    let control = c_be_u32(payload, 16)?;
    let code = c_be_u32(payload, 20)?;
    let mut tokens = String::from("vmtp");
    push_if(&mut tokens, "clientid", clientid, 1);
    push_if(&mut tokens, "transid", transid, 1);
    push_if(&mut tokens, "dlvrmask", dlvrmask, 0);
    push_if(&mut tokens, "control", control, 0);
    push_if(&mut tokens, "code", code, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Vmtp,
        tokens,
        residual_payload: payload.get(28..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
