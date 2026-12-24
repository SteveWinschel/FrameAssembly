//! FIX Simple Binary Encoding (SBE) w/ SOFH (`fixsbe`) reverse decompiler.
//!
//! Standard: FIX SBE v2 / SOFH v1 (<https://www.fixtrading.org/standards/sbe/>).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_le_u16, push_bytes_if};

/// Attempts to dissect a `fixsbe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fixsbe(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }
    let msglen = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    if msglen < 14 || msglen > payload.len() {
        return None;
    }
    let enctype = c_be_u16(payload, 4)?;
    let (blocklen, templateid, schemaid, schemaver) = if enctype == 0x50EB {
        (
            c_be_u16(payload, 6)?,
            c_be_u16(payload, 8)?,
            c_be_u16(payload, 10)?,
            c_be_u16(payload, 12)?,
        )
    } else if enctype == 0xEB50 {
        (
            c_le_u16(payload, 6)?,
            c_le_u16(payload, 8)?,
            c_le_u16(payload, 10)?,
            c_le_u16(payload, 12)?,
        )
    } else {
        return None;
    };

    let mut out = String::from("fixsbe");
    if enctype != 0xEB50 {
        let _ = write!(out, " enctype 0x{enctype:04x}");
    }
    if blocklen != 0 {
        let _ = write!(out, " blocklen {blocklen}");
    }
    if templateid != 1 {
        let _ = write!(out, " templateid {templateid}");
    }
    if schemaid != 1 {
        let _ = write!(out, " schemaid {schemaid}");
    }
    if schemaver != 1 {
        let _ = write!(out, " schemaver {schemaver}");
    }
    push_bytes_if(&mut out, "body", payload.get(14..msglen)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Fixsbe,
        tokens: out,
        residual_payload: payload.get(msglen..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
