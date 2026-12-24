//! SPICE Remote Desktop Protocol (`spice`) reverse decompiler.
//!
//! Standard: SPICE Protocol Specification (spice-space.org).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default trailing `SpiceLinkMess` bytes (14 zero bytes in `DEFAULT_BODY`).
const DEFAULT_DATA: &[u8] = &[0u8; 14];

/// Attempts to dissect a `spice` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_spice(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::spice::DEFAULT_BODY;
    if payload == def {
        return Some(ProtocolDissection {
            protocol: Protocol::Spice,
            tokens: String::from("spice"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    if payload.len() < 22 || payload.get(..4) != Some(b"REDQ") {
        return None;
    }
    let majorver = c_le_u32(payload, 4)?;
    let minorver = c_le_u32(payload, 8)?;
    let msgsize = c_le_u32(payload, 12)?;
    let connid = c_le_u32(payload, 16)?;
    let channeltype = *payload.get(20)?;
    let channelid = *payload.get(21)?;
    let data = payload.get(22..)?;

    let mut tokens = String::from("spice");
    push_if(&mut tokens, "majorver", majorver, 2);
    push_if(&mut tokens, "minorver", minorver, 2);
    let default_msgsize = if data == DEFAULT_DATA {
        16u32
    } else {
        u32::try_from(6usize.saturating_add(data.len())).unwrap_or(u32::MAX)
    };
    push_if(&mut tokens, "msgsize", msgsize, default_msgsize);
    push_if(&mut tokens, "connid", connid, 0);
    push_if(&mut tokens, "channeltype", channeltype, 1);
    push_if(&mut tokens, "channelid", channelid, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Spice,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
