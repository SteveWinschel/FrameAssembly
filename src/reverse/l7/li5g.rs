//! ETSI 5G Lawful Interception (X2/X3) (`li5g`) reverse decompiler.
//!
//! Standard: ETSI TS 103 221-2 (Internal Network Interface X2/X3 for 5G LI).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};

/// Attempts to dissect an ETSI TS 103 221-2 `li5g` 40-byte mandatory header.
pub(crate) fn dissect_li5g(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 {
        return None;
    }
    let version = c_be_u16(payload, 0)?;
    let pdutype = c_be_u16(payload, 2)?;
    let hdrlen = c_be_u32(payload, 4)?;
    let paylen = usize::try_from(c_be_u32(payload, 8)?).ok()?;
    let end = 40usize.checked_add(paylen)?;
    if !(1..=2).contains(&version)
        || !(1..=4).contains(&pdutype)
        || hdrlen != 40
        || end != payload.len()
    {
        return None;
    }
    let payloadfmt = c_be_u16(payload, 12)?;
    let direction = c_be_u16(payload, 14)?;
    let xid = payload.get(16..32)?;
    let cid = c_be_u64(payload, 32)?;

    let mut out = String::from("li5g");
    if version != 2 {
        let _ = write!(out, " version {version}");
    }
    if pdutype != 1 {
        let _ = write!(out, " pdutype {pdutype}");
    }
    if payloadfmt != 0 {
        let _ = write!(out, " payloadfmt {payloadfmt}");
    }
    if direction != 0 {
        let _ = write!(out, " direction {direction}");
    }
    push_bytes_if(&mut out, "xid", xid, &[0u8; 16]);
    if cid != 0 {
        let _ = write!(out, " cid {cid}");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Li5g,
        tokens: out,
        residual_payload: payload.get(40..end).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
