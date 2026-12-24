//! Alcatel-Lucent Universal Alcatel over UDP (`uaudp`) reverse decompiler.
//!
//! Standard: Alcatel-Lucent UA/UDP (UDP 32000/32512, Wireshark packet-uaudp.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `uaudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_uaudp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::uaudp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Uaudp,
            tokens: String::from("uaudp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
