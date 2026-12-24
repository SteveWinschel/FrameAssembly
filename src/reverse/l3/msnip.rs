//! Multicast Source Notification of Interest Protocol (`msnip`) reverse decompiler.
//!
//! Standard: draft-ietf-magma-msnip (IGMP message type 0x23).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `msnip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msnip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.first().copied() != Some(0x23) {
        return None;
    }
    let msgtype = *payload.first()?;
    let mut tokens = String::from("msnip");
    push_if(&mut tokens, "msgtype", msgtype, 0x23);
    Some(ProtocolDissection {
        protocol: Protocol::Msnip,
        tokens,
        residual_payload: payload.get(8..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
