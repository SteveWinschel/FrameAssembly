//! GigE Vision Streaming Protocol (`gvsp`) reverse decompiler.
//!
//! Standard: AIA GigE Vision Standard 2.0 (GVSP, UDP 20202).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `gvsp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gvsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let status = c_be_u16(payload, 0)?;
    let blockid = c_be_u16(payload, 2)?;
    let format = *payload.get(4)?;
    let packetid = u32::from_be_bytes([0, *payload.get(5)?, *payload.get(6)?, *payload.get(7)?]);
    let payloadtype = c_be_u16(payload, 8)?;

    let mut out = String::from("gvsp");
    push_if(&mut out, "status", status, 0);
    push_if(&mut out, "blockid", blockid, 1);
    push_if(&mut out, "format", format, 1);
    push_if(&mut out, "packetid", packetid, 0);
    push_if(&mut out, "payloadtype", payloadtype, 0);

    let consumed = if payload.len() >= 40
        && payload.get(10..12) == Some(&[0u8; 2])
        && payload.get(12..40)?.iter().any(|&b| b != 0)
    {
        let timestamp = c_be_u64(payload, 12)?;
        let pixelformat = c_be_u32(payload, 20)?;
        let sizex = c_be_u32(payload, 24)?;
        let sizey = c_be_u32(payload, 28)?;
        let offsetx = c_be_u32(payload, 32)?;
        let offsety = c_be_u32(payload, 36)?;
        push_if(&mut out, "timestamp", timestamp, 0);
        push_hex(&mut out, "pixelformat", u64::from(pixelformat), 0, 8);
        push_if(&mut out, "sizex", sizex, 0);
        push_if(&mut out, "sizey", sizey, 0);
        push_if(&mut out, "offsetx", offsetx, 0);
        push_if(&mut out, "offsety", offsety, 0);
        40usize
    } else if payload.get(10..16) == Some(&[0u8; 6]) {
        16usize
    } else {
        return None;
    };
    Some(sd(
        Protocol::Gvsp,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
