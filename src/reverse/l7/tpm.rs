//! TPM 2.0 Command/Response Protocol (`tpm`) reverse decompiler.
//!
//! Standard: TCG TPM 2.0 Library Specification Part 3 (TCP 2321-2322).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `tpm` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tpm(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 {
        return None;
    }
    let tag = c_be_u16(payload, 0)?;
    if !matches!(tag, 0x8001 | 0x8002 | 0x00C4) {
        return None;
    }
    let paramsize = usize::try_from(c_be_u32(payload, 2)?).ok()?;
    if paramsize < 10 || paramsize > payload.len() {
        return None;
    }
    let cmdcode = c_be_u32(payload, 6)?;
    let params = payload.get(10..paramsize)?;

    let mut tokens = String::from("tpm");
    push_if(&mut tokens, "tag", tag, 0x8001);
    push_if(&mut tokens, "cmdcode", cmdcode, 0x0144);
    match (cmdcode, params.len()) {
        (0x0144, 0) | (0x017B, 0) | (0x017A, 0) => {
            push_bool_if(&mut tokens, "response", true, false)
        }
        (0x0144, 2) => push_if(&mut tokens, "startup", c_be_u16(params, 0)?, 0),
        (0x017B, 2) => push_if(&mut tokens, "bytesreq", c_be_u16(params, 0)?, 0),
        (0x017A, 12) => {
            push_if(&mut tokens, "cap", c_be_u32(params, 0)?, 0);
            push_if(&mut tokens, "prop", c_be_u32(params, 4)?, 0);
            push_if(&mut tokens, "propcount", c_be_u32(params, 8)?, 0);
        }
        _ if !params.is_empty() && params.iter().all(|&b| b == 0) => {
            push_if(&mut tokens, "paramsize", paramsize as u32, 12);
        }
        _ => push_bytes_if(&mut tokens, "bodyhex", params, &[]),
    }

    Some(ProtocolDissection {
        protocol: Protocol::Tpm,
        tokens,
        residual_payload: payload.get(paramsize..)?.to_vec(),
        explicit_transport: None,
    })
}
