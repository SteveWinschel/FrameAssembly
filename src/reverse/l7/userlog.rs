//! H3C/Huawei UserLog Telemetry (`userlog`) reverse decompiler.
//!
//! Standard: H3C/Huawei UserLog binary NAT/flow export (Wireshark packet-userlog.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `userlog` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_userlog(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::userlog::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Userlog,
            tokens: String::from("userlog"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
