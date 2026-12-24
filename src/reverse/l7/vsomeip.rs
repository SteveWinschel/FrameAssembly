//! COVESA vSomeIP Internal Routing IPC (`vsomeip`) reverse decompiler.
//!
//! Standard: COVESA vSomeIP Routing Protocol (github.com/COVESA/vsomeip).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default vSomeIP frame start cookie (`0x67376D07`).
const DEFAULT_START: u32 = 0x6737_6D07;
/// Default vSomeIP frame end cookie (`0x076D3767`).
const DEFAULT_END: u32 = 0x076D_3767;
/// Default vSomeIP command body (1 zero byte).
const DEFAULT_DATA: &[u8] = &[0x00];

/// Attempts to dissect a `vsomeip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vsomeip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 17 {
        return None;
    }
    let tail_off = payload.len() - 4;
    if c_be_u32(payload, 0)? != DEFAULT_START || c_be_u32(payload, tail_off)? != DEFAULT_END {
        return None;
    }
    let command = *payload.get(4)?;
    let version = *payload.get(5)?;
    let client = c_be_u16(payload, 6)?;
    let size = c_be_u32(payload, 8)?;
    let data = payload.get(12..tail_off)?;

    let mut tokens = String::from("vsomeip");
    push_if(&mut tokens, "command", command, 0);
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "client", client, 1);
    let default_size = if data == DEFAULT_DATA {
        0u32
    } else {
        u32::try_from(data.len()).unwrap_or(u32::MAX)
    };
    push_if(&mut tokens, "size", size, default_size);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Vsomeip,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
