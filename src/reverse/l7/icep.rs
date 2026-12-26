//! ZeroC IceP (`icep`) reverse decompiler.
//!
//! Standard: ZeroC Ice Protocol Specification (IceP, TCP/UDP 4061).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_le_u32;
use crate::reverse::l7::push_str_mod;

/// Reads a ZeroC Ice size-prefixed UTF-8 string starting at `off`.
fn read_ice_str(data: &[u8], off: usize) -> Option<(&str, usize)> {
    let tag = *data.get(off)?;
    let (len, start) = if tag < 255 {
        (usize::from(tag), off.checked_add(1)?)
    } else {
        (
            usize::try_from(c_le_u32(data, off.checked_add(1)?)?).ok()?,
            off.checked_add(5)?,
        )
    };
    let end = start.checked_add(len)?;
    let text = core::str::from_utf8(data.get(start..end)?).ok()?;
    Some((text, end))
}

/// Attempts to dissect an `icep` fixed header and optional Request body.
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
    let size = usize::try_from(c_le_u32(payload, 10)?).ok()?;
    if msgtype > 4 || size < 14 || size > payload.len() {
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
    let has_body = size > 14;
    let default_msgtype = if has_body { 0 } else { 3 };
    if msgtype != default_msgtype {
        let _ = write!(out, " msgtype {msgtype}");
    }
    if compression != 0 {
        let _ = write!(out, " compression {compression}");
    }

    if has_body {
        let body = payload.get(14..size)?;
        let reqid = c_le_u32(body, 0)?;
        let (idname, p1) = read_ice_str(body, 4)?;
        if *body.get(p1)? != 0x00 || *body.get(p1.checked_add(1)?)? != 0x00 {
            return None;
        }
        let (operation, p2) = read_ice_str(body, p1.checked_add(2)?)?;
        let opmode = *body.get(p2)?;
        if opmode > 2
            || *body.get(p2.checked_add(1)?)? != 0x00
            || body.get(p2.checked_add(2)?..) != Some(&[0x06, 0x00, 0x00, 0x00, 0x01, 0x00])
        {
            return None;
        }
        if reqid != 1 || (idname.is_empty() && operation.is_empty() && opmode == 0) {
            let _ = write!(out, " reqid {reqid}");
        }
        if !idname.is_empty() {
            push_str_mod(&mut out, "idname", idname);
        }
        if !operation.is_empty() {
            push_str_mod(&mut out, "operation", operation);
        }
        if opmode != 0 {
            let _ = write!(out, " opmode {opmode}");
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Icep,
        tokens: out,
        residual_payload: payload.get(size..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
