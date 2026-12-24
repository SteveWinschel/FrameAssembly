//! Linux USB/IP Protocol (`usbip`) reverse decompiler.
//!
//! Standard: Linux kernel Documentation/usb/usbip_protocol.rst (TCP 3240).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `usbip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_usbip(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::usbip::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Usbip,
            tokens: String::from("usbip"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
