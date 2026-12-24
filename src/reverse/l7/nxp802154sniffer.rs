//! NXP 802.15.4 Sniffer Protocol (`nxp802154sniffer`) reverse decompiler.
//!
//! Standard: NXP JN51xx/KW41Z IEEE 802.15.4 Sniffer UDP Format (UDP 49999).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `nxp802154sniffer` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nxp802154sniffer(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::nxp802154sniffer::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Nxp802154sniffer,
            tokens: String::from("nxp802154sniffer"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
