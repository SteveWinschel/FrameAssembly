//! BMW High-Speed Fahrzeugzugang (HSFZ) (`hsfz`) reverse decompiler.
//!
//! Standard: BMW HSFZ Automotive Diagnostic Transport (TCP 6801 / UDP 6811).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::hsfz::DEFAULT_UDSDATA;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::l7::push_str_mod;

/// Attempts to dissect an `hsfz` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hsfz(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let hsfz_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let end = 4usize.checked_add(hsfz_len)?;
    if hsfz_len < 4 || end > payload.len() {
        return None;
    }
    let ctrlword = c_be_u16(payload, 4)?;
    let srcaddr = *payload.get(6)?;
    let targetaddr = *payload.get(7)?;
    let udsdata = payload.get(8..end)?;

    let mut out = String::from("hsfz");
    if ctrlword != 0x0001 {
        let _ = write!(out, " ctrlword 0x{ctrlword:04x}");
    }
    if srcaddr != 0xF4 {
        let _ = write!(out, " srcaddr 0x{srcaddr:02x}");
    }
    if targetaddr != 0x10 {
        let _ = write!(out, " targetaddr 0x{targetaddr:02x}");
    }
    if udsdata.is_empty() {
        out.push_str(" udsdata \"\"");
    } else {
        push_bytes_if(&mut out, "udsdata", udsdata, DEFAULT_UDSDATA);
    }

    let tail = payload.get(end..).unwrap_or(&[]);
    let residual = if !tail.is_empty()
        && tail.iter().all(|&b| b.is_ascii_graphic() || b == b' ')
        && let Ok(idstr) = core::str::from_utf8(tail)
    {
        push_str_mod(&mut out, "idstr", idstr);
        alloc::vec::Vec::new()
    } else {
        tail.to_vec()
    };

    Some(ProtocolDissection {
        protocol: Protocol::Hsfz,
        tokens: out,
        residual_payload: residual,
        explicit_transport: None,
    })
}
