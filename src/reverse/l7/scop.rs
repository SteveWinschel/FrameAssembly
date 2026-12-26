//! ZigBee Smart Energy / SCoP Transport (`scop`) reverse decompiler.
//!
//! Standard: ZigBee SCoP (Smart Control Protocol, UDP/TCP 17755-17756, Wireshark packet-scop.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `scop` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scop(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 || payload.get(8..10)? != [0u8; 2] {
        return None;
    }
    let xport = *payload.first()?;
    let version = *payload.get(1)?;
    let length = c_be_u16(payload, 2)?;
    let service = c_be_u16(payload, 4)?;
    let msg_type = *payload.get(6)?;
    let status = *payload.get(7)?;

    let mut tokens = String::from("scop");
    push_if(&mut tokens, "xport", xport, 1);
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "length", length, 1);
    push_if(&mut tokens, "service", service, 0);
    push_if(&mut tokens, "type", msg_type, 0);
    push_if(&mut tokens, "status", status, 0);

    Some(ProtocolDissection {
        protocol: Protocol::Scop,
        tokens,
        residual_payload: payload.get(10..)?.to_vec(),
        explicit_transport: None,
    })
}
