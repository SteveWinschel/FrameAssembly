//! Novell Cluster Services (`ncs`) reverse decompiler.
//!
//! Standard: Novell Cluster Services Heartbeat (Wireshark packet-ncs.c, IP 224).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `ncs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ncs(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::ncs::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ncs,
            tokens: String::from("ncs"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    let mut tokens = String::from("ncs");
    let _ = write!(tokens, " rawbody \"{}\"", bytes_to_hex_lower(payload));
    Some(ProtocolDissection {
        protocol: Protocol::Ncs,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
