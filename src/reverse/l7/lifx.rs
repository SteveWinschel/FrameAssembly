//! LIFX LAN Protocol (`lifx`) reverse decompiler.
//!
//! Standard: LIFX LAN Protocol Specification (<https://lan.developer.lifx.com/docs/packet-contents>).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bool_if, push_bytes_if};

/// Attempts to dissect a `lifx` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lifx(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 36 {
        return None;
    }
    let size = usize::from(c_le_u16(payload, 0)?);
    if size < 36 || size > payload.len() {
        return None;
    }
    let frame_opts = c_le_u16(payload, 2)?;
    let origin = ((frame_opts >> 14) & 0x03) as u8;
    let tagged = ((frame_opts >> 13) & 1) != 0;
    let addressable = ((frame_opts >> 12) & 1) != 0;
    let protocol = frame_opts & 0x0FFF;
    let ack_res = *payload.get(22)?;
    if protocol != 1024
        || (ack_res & !0x03) != 0
        || payload.get(16..22) != Some(&[0u8; 6])
        || payload.get(24..32) != Some(&[0u8; 8])
        || payload.get(34..36) != Some(&[0u8; 2])
    {
        return None;
    }
    let source = c_le_u32(payload, 4)?;
    let target = payload.get(8..16)?;
    let resreq = (ack_res & 1) != 0;
    let ackreq = (ack_res & 2) != 0;
    let seqno = *payload.get(23)?;
    let msgtype = c_le_u16(payload, 32)?;

    let mut out = String::from("lifx");
    if origin != 0 {
        let _ = write!(out, " origin {origin}");
    }
    push_bool_if(&mut out, "tagged", tagged, true);
    push_bool_if(&mut out, "addressable", addressable, true);
    if source != 1 {
        let _ = write!(out, " source {source}");
    }
    push_bytes_if(&mut out, "target", target, &[0u8; 8]);
    push_bool_if(&mut out, "resreq", resreq, false);
    push_bool_if(&mut out, "ackreq", ackreq, false);
    if seqno != 1 {
        let _ = write!(out, " seqno {seqno}");
    }
    if msgtype != 2 {
        let _ = write!(out, " msgtype {msgtype}");
    }
    push_bytes_if(&mut out, "msgdata", payload.get(36..size)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Lifx,
        tokens: out,
        residual_payload: payload.get(size..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
