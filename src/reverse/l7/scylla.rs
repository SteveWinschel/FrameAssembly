//! ScyllaDB Internal Seastar RPC (`scylla`) reverse decompiler.
//!
//! Standard: ScyllaDB Seastar RPC Wire Format (Wireshark packet-scylla.c).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, c_le_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `scylla` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scylla(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let verb = c_le_u32(payload, 0)?;
    let msgid = c_le_u64(payload, 4)?;
    let timeout = c_le_u32(payload, 12)?;

    let mut tokens = String::from("scylla");
    push_if(&mut tokens, "verb", verb, 4);
    push_if(&mut tokens, "msgid", msgid, 0);
    push_if(&mut tokens, "timeout", timeout, 0);

    if payload.len() >= 20 {
        let length = c_le_u32(payload, 16)?;
        let data = payload.get(20..)?;
        let default_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        if length != default_len || data.is_empty() {
            let _ = write!(tokens, " length {length}");
        }
        push_bytes_if(&mut tokens, "data", data, &[]);
        return Some(ProtocolDissection {
            protocol: Protocol::Scylla,
            tokens,
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }

    Some(ProtocolDissection {
        protocol: Protocol::Scylla,
        tokens,
        residual_payload: payload.get(16..)?.to_vec(),
        explicit_transport: None,
    })
}
