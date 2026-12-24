//! OmniPeek / AiroPeek Remote 802.11 Capture (`peekremote`) reverse decompiler.
//!
//! Standard: WildPackets/Savvius OmniPeek PeekRemote protocol (Wireshark packet-peekremote.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `peekremote` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_peekremote(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::peekremote::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Peekremote,
            tokens: String::from("peekremote"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
