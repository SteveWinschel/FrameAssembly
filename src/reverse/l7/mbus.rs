//! Wired M-Bus (EN 13757-2/-3) over TCP (`mbus`) reverse decompiler.
//!
//! Standard: EN 13757-2 / M-Bus Doc (<https://m-bus.com/documentation>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `mbus` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mbus(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::mbus::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Mbus,
            tokens: String::from("mbus"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
