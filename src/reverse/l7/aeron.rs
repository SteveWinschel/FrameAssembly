//! Aeron Reliable UDP Messaging Transport (`aeron`) reverse decompiler.
//!
//! Standard: Real Logic Aeron Binary Wire Protocol (UDP 40123).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_le_u16, c_le_u32, c_le_u64, push_bytes_if};

/// Default 28 zero body bytes appended after the 32-byte Aeron frame header.
const DEFAULT_FRAME_BODY: &[u8] = &[0u8; 28];

/// Attempts to dissect an `aeron` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_aeron(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 32 {
        return None;
    }
    let framelen = c_le_u32(payload, 0)? as i32;
    let version = *payload.get(4)?;
    let flags = *payload.get(5)?;
    let hdrtype = c_le_u16(payload, 6)?;
    let termoffset = c_le_u32(payload, 8)? as i32;
    let sessionid = c_le_u32(payload, 12)?;
    let streamid = c_le_u32(payload, 16)?;
    let termid = c_le_u32(payload, 20)?;
    let reserved = c_le_u64(payload, 24)? as i64;
    if version != 0 || hdrtype > 6 || framelen < 0 {
        return None;
    }

    let mut out = String::from("aeron");
    if framelen != 32 {
        let _ = write!(out, " framelen {framelen}");
    }
    if flags != 0xC0 {
        let _ = write!(out, " flags 0x{flags:02x}");
    }
    if hdrtype != 1 {
        let _ = write!(out, " hdrtype {hdrtype}");
    }
    if termoffset != 0 {
        let _ = write!(out, " termoffset {termoffset}");
    }
    if sessionid != 1 {
        let _ = write!(out, " sessionid {sessionid}");
    }
    if streamid != 1 {
        let _ = write!(out, " streamid {streamid}");
    }
    if termid != 1 {
        let _ = write!(out, " termid {termid}");
    }
    if reserved != 0 {
        let _ = write!(out, " reserved {reserved}");
    }

    let tail = payload.get(32..)?;
    let residual_payload = if tail.starts_with(DEFAULT_FRAME_BODY) {
        tail.get(DEFAULT_FRAME_BODY.len()..).unwrap_or(&[]).to_vec()
    } else if tail.is_empty() {
        out.push_str(" body \"\"");
        alloc::vec::Vec::new()
    } else {
        push_bytes_if(&mut out, "body", tail, DEFAULT_FRAME_BODY);
        alloc::vec::Vec::new()
    };

    Some(ProtocolDissection {
        protocol: Protocol::Aeron,
        tokens: out,
        residual_payload,
        explicit_transport: None,
    })
}
