//! BSD Time Synchronization Protocol (timed) (`tsp`) reverse decompiler.
//!
//! Standard: BSD timed(8) Time Synchronization Protocol (UDP 525).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `tsp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let msg_type = *payload.first()?;
    let version = *payload.get(1)?;
    if msg_type > 24 || version == 0 {
        return None;
    }
    let seq = c_be_u16(payload, 2)?;
    let host_slot = payload.get(12..28)?;
    let nul = host_slot
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(host_slot.len());
    let hostname = core::str::from_utf8(host_slot.get(..nul)?).ok()?;

    let mut tokens = String::from("tsp");
    push_if(&mut tokens, "type", msg_type, 1);
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "sequence", seq, 0);
    if msg_type == 18 {
        push_if(&mut tokens, "hopcnt", *payload.get(4)?, 0);
    } else {
        push_if(&mut tokens, "sec", c_be_u32(payload, 4)?, 0);
        push_if(&mut tokens, "usec", c_be_u32(payload, 8)?, 0);
    }
    push_str_if(&mut tokens, "hostname", hostname, "host1");

    Some(ProtocolDissection {
        protocol: Protocol::Tsp,
        tokens,
        residual_payload: payload.get(28..)?.to_vec(),
        explicit_transport: None,
    })
}
