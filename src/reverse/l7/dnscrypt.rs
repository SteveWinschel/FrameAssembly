//! DNSCrypt v2 Protocol (`dnscrypt`) reverse decompiler.
//!
//! Standard: DNSCrypt v2 Specification (<https://dnscrypt.info/protocol/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dnscrypt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dnscrypt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::dnscrypt::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dnscrypt,
            tokens: String::from("dnscrypt"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
