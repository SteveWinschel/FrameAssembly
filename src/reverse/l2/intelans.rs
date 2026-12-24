//! Intel ANS NIC Teaming Probe (`intelans`) reverse decompiler.
//!
//! Standard: Intel Advanced Networking Services Probe (EtherType 0x886D).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `intelans` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_intelans(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::intelans::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Intelans,
            tokens: String::from("intelans"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
