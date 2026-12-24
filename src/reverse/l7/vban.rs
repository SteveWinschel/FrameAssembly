//! VB-Audio VBAN Audio-over-IP (`vban`) reverse decompiler.
//!
//! Standard: VB-Audio VBAN Protocol Spec (<https://vb-audio.com/Services/support.htm#VBAN>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Default VBAN audio sample bytes (4 zero bytes).
const DEFAULT_AUDIO: &[u8] = &[0u8; 4];

/// Attempts to dissect a `vban` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vban(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 || payload.get(..4) != Some(b"VBAN") {
        return None;
    }
    let sr_byte = *payload.get(4)?;
    let subproto = sr_byte >> 5;
    let srindex = sr_byte & 0x1F;
    let nbsamples = *payload.get(5)?;
    let nbchannels = *payload.get(6)?;
    let fmt_byte = *payload.get(7)?;
    let codec = fmt_byte >> 4;
    let datafmt = fmt_byte & 0x0F;
    let raw_name = payload.get(8..24)?;
    let name_trim = match raw_name.iter().position(|&b| b == 0) {
        Some(idx) => raw_name.get(..idx)?,
        None => raw_name,
    };
    let streamname = core::str::from_utf8(name_trim).ok()?;
    let framecounter = c_le_u32(payload, 24)?;
    let audiodata = payload.get(28..)?;

    let mut tokens = String::from("vban");
    push_if(&mut tokens, "subproto", subproto, 0);
    push_if(&mut tokens, "srindex", srindex, 3);
    push_if(&mut tokens, "nbsamples", nbsamples, 0);
    push_if(&mut tokens, "nbchannels", nbchannels, 1);
    push_if(&mut tokens, "datafmt", datafmt, 1);
    push_if(&mut tokens, "codec", codec, 0);
    push_str_if(&mut tokens, "streamname", streamname, "Stream1");
    push_if(&mut tokens, "framecounter", framecounter, 1);
    push_bytes_if(&mut tokens, "audiodata", audiodata, DEFAULT_AUDIO);

    Some(ProtocolDissection {
        protocol: Protocol::Vban,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
