//! Aastra/Mitel DECT-over-Ethernet (0xA000) (`dectmitel`) reverse decompiler.
//!
//! Standard: Mitel DECT-over-Ethernet (EtherType 0xA000).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dectmitel` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dectmitel(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::dectmitel::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dectmitel,
            tokens: String::from("dectmitel"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
