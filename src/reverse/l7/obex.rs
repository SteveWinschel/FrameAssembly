//! OBEX (Object Exchange) over TCP/IP (`obex`) reverse decompiler.
//!
//! Standard: IrDA / Bluetooth SIG OBEX 1.5 (TCP/UDP 650).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `obex` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_obex(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::obex::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Obex,
            tokens: String::from("obex"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
