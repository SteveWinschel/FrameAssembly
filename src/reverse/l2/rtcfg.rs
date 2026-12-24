//! RTnet Real-Time Configuration Protocol (0x9022) (`rtcfg`) reverse decompiler.
//!
//! Standard: RTnet RTcfg (EtherType 0x9022).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rtcfg` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtcfg(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::rtcfg::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rtcfg,
            tokens: String::from("rtcfg"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
