//! Android Debug Bridge Client-Server (`adbcs`) reverse decompiler.
//!
//! Standard: Android ADB Host Server ASCII Protocol (TCP 5037).

use alloc::format;
use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect an `adbcs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_adbcs(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let mut t = String::from("adbcs");
    let end = if payload.starts_with(b"OKAY") {
        push_str_if(&mut t, "status", "OKAY", "");
        4
    } else if payload.starts_with(b"FAIL") && payload.len() >= 8 {
        let len_s = core::str::from_utf8(payload.get(4..8)?).ok()?;
        let rlen = usize::from_str_radix(len_s, 16).ok()?;
        let reason = core::str::from_utf8(payload.get(8..8usize.checked_add(rlen)?)?).ok()?;
        push_str_if(&mut t, "status", "FAIL", "");
        push_str_if(&mut t, "failreason", reason, "");
        8 + rlen
    } else if payload.get(0..4)?.iter().all(|b| b.is_ascii_hexdigit()) {
        let len_s = core::str::from_utf8(payload.get(0..4)?).ok()?;
        let slen = usize::from_str_radix(len_s, 16).ok()?;
        let svc = core::str::from_utf8(payload.get(4..4usize.checked_add(slen)?)?).ok()?;
        let expected_hl = format!("{slen:04x}");
        if !len_s.eq_ignore_ascii_case(&expected_hl) {
            push_str_if(&mut t, "hexlen", len_s, "000c");
        }
        push_str_if(&mut t, "service", svc, "host:version");
        4 + slen
    } else {
        return None;
    };
    Some(sd(
        Protocol::Adbcs,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
