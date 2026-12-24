//! MSN Messenger Service (MSNP) (`msnms`) reverse decompiler.
//!
//! Standard: MSNP (TCP `1863`).

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::String;

/// Attempts to dissect an `msnms` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msnms(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let crlf_pos = payload.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf_pos)?).ok()?;
    let mut t = String::from("msnms");
    let mut parts = line.splitn(3, ' ');
    if let (Some(cmd), Some(trid_s)) = (parts.next(), parts.next())
        && !cmd.is_empty()
        && cmd.bytes().all(|b| b.is_ascii_alphanumeric())
        && let Ok(trid) = trid_s.parse::<u32>()
    {
        let args = parts.next().unwrap_or("");
        push_str_if(&mut t, "cmd", cmd, "VER");
        push_if(&mut t, "trid", trid, 1);
        push_str_if(&mut t, "args", args, "MSNP18 CVR0");
    } else if !line.is_empty() && line.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        push_str_if(&mut t, "raw", line, "");
    } else {
        return None;
    }

    Some(sd(
        Protocol::Msnms,
        t,
        payload.get(crlf_pos + 2..).unwrap_or(&[]).to_vec(),
    ))
}
