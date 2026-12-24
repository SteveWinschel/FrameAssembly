//! TURN ChannelData Framing (RFC 8656) (`turnchannel`) reverse decompiler.
//!
//! Standard: RFC 5766 / RFC 8656 Section 12.4 (TURN ChannelData).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default TURN channel number (`0x4000`).
const DEFAULT_CHANNEL: u16 = 0x4000;
/// Default TURN ChannelData relayed payload (`"abcd"`).
const DEFAULT_DATA: &[u8] = b"abcd";

/// Attempts to dissect a `turnchannel` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_turnchannel(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let channel = c_be_u16(payload, 0)?;
    if !(0x4000..=0x7FFF).contains(&channel) {
        return None;
    }
    let length = usize::from(c_be_u16(payload, 2)?);
    if length == 0 {
        return None;
    }
    let end = 4usize.checked_add(length)?;
    let data = payload.get(4..end)?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("turnchannel");
    push_if(&mut tokens, "channel", channel, DEFAULT_CHANNEL);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Turnchannel,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
