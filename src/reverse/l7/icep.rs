//! ZeroC IceP (`icep`) reverse decompiler.
//!
//! Standard: ZeroC Ice Protocol Specification (IceP, TCP/UDP 4061).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_le_u32;

/// Attempts to dissect an `icep` 14-byte fixed header back into canonical `.frasm` tokens.
pub(crate) fn dissect_icep(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 || payload.get(0..4) != Some(b"IceP") {
        return None;
    }
    let protomajor = *payload.get(4)?;
    let protominor = *payload.get(5)?;
    let encmajor = *payload.get(6)?;
    let encminor = *payload.get(7)?;
    let msgtype = *payload.get(8)?;
    let compression = *payload.get(9)?;
    let size = c_le_u32(payload, 10)?;
    if msgtype > 4 || size != 14 {
        return None;
    }

    let mut out = String::from("icep");
    if protomajor != 1 {
        let _ = write!(out, " protomajor {protomajor}");
    }
    if protominor != 0 {
        let _ = write!(out, " protominor {protominor}");
    }
    if encmajor != 1 {
        let _ = write!(out, " encmajor {encmajor}");
    }
    if encminor != 0 {
        let _ = write!(out, " encminor {encminor}");
    }
    if msgtype != 3 {
        let _ = write!(out, " msgtype {msgtype}");
    }
    if compression != 0 {
        let _ = write!(out, " compression {compression}");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Icep,
        tokens: out,
        residual_payload: payload.get(14..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
