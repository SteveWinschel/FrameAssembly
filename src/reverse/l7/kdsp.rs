//! Kismet Drone/Server Protocol (`kdsp`) reverse decompiler.
//!
//! Standard: Kismet Drone/Server Binary Protocol (KDSP, TCP 2502).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::l7::push_str_mod;

/// Attempts to dissect a `kdsp` 12-byte wire header and optional metadata TLVs.
pub(crate) fn dissect_kdsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || c_be_u32(payload, 0)? != 0xDECA_FBAD {
        return None;
    }
    let command = c_be_u32(payload, 4)?;
    let tlv_len = usize::try_from(c_be_u32(payload, 8)?).ok()?;
    let end = 12usize.checked_add(tlv_len)?;
    if end > payload.len() {
        return None;
    }

    let mut out = String::from("kdsp");
    if command != 0 {
        let _ = write!(out, " command {command}");
    }
    let tlvs = payload.get(12..end)?;
    let mut pos = 0usize;
    while pos < tlvs.len() {
        let tag = *tlvs.get(pos)?;
        let len = usize::from(c_be_u16(tlvs, pos.checked_add(1)?)?);
        let vstart = pos.checked_add(3)?;
        let vend = vstart.checked_add(len)?;
        let val = tlvs.get(vstart..vend)?;
        match tag {
            1 if len == 4 => {
                let _ = write!(out, " kdspver {}", c_be_u32(val, 0)?);
            }
            2 => push_str_mod(&mut out, "serverver", core::str::from_utf8(val).ok()?),
            3 => push_str_mod(&mut out, "hostname", core::str::from_utf8(val).ok()?),
            4 if len == 4 => {
                let _ = write!(out, " strflags {}", c_be_u32(val, 0)?);
            }
            5 => push_str_mod(&mut out, "message", core::str::from_utf8(val).ok()?),
            6 if len == 2 => {
                let _ = write!(out, " freq {}", c_be_u16(val, 0)?);
            }
            7 if len == 2 => {
                let v = i16::from_be_bytes(c_be_u16(val, 0)?.to_be_bytes());
                let _ = write!(out, " signal {v}");
            }
            8 if len == 2 => {
                let v = i16::from_be_bytes(c_be_u16(val, 0)?.to_be_bytes());
                let _ = write!(out, " noise {v}");
            }
            9 if len == 2 => {
                let _ = write!(out, " channel {}", c_be_u16(val, 0)?);
            }
            _ => return None,
        }
        pos = vend;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Kdsp,
        tokens: out,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
