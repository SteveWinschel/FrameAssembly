//! Time Protocol (RFC 868) (`timeproto`) reverse decompiler.
//!
//! Standard: RFC 868 (Time Protocol, TCP/UDP 37).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if};

/// Default RFC 868 timestamp (`3_900_000_000`).
const DEFAULT_TIMESTAMP: u32 = 3_900_000_000;

/// Attempts to dissect a `timeproto` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_timeproto(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() != 4 {
        return None;
    }
    let timestamp = c_be_u32(payload, 0)?;
    let mut tokens = String::from("timeproto");
    push_if(&mut tokens, "timestamp", timestamp, DEFAULT_TIMESTAMP);

    Some(ProtocolDissection {
        protocol: Protocol::Timeproto,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
