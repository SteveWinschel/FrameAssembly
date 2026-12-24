//! IEC 61162-450 Maritime Lightweight Ethernet (LWE) (`iec61162450`) reverse decompiler.
//!
//! Standard: IEC 61162-450:2018 (<https://webstore.iec.ch/publication/31861>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `iec61162450` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iec61162450(payload: &[u8]) -> Option<ProtocolDissection> {
    let after = payload.strip_prefix(b"UdPbC\x00\\")?;
    let end_tag = find_subslice(after, b"\\")?;
    let raw_tag = core::str::from_utf8(after.get(..end_tag)?).ok()?;
    let tag_body = raw_tag.split('*').next()?;
    let sent_start = after.get(end_tag + 1..)?;
    let crlf = find_subslice(sent_start, b"\r\n")?;
    let sentence = core::str::from_utf8(sent_start.get(..crlf)?).ok()?;
    let end = 7 + end_tag + 1 + crlf + 2;

    let mut t = String::from("iec61162450");
    for kv in tag_body.split(',') {
        if let Some(v) = kv.strip_prefix("s:") {
            push_str_if(&mut t, "srctag", v, "IN0001");
        } else if let Some(v) = kv.strip_prefix("d:") {
            push_str_if(&mut t, "dsttag", v, "");
        } else if let Some(v) = kv.strip_prefix("n:")
            && let Ok(n) = v.parse::<u32>()
        {
            push_if(&mut t, "lineno", n, 0);
        } else if let Some(v) = kv.strip_prefix("g:") {
            push_str_if(&mut t, "grpcount", v, "");
        }
    }
    push_str_if(
        &mut t,
        "sentence",
        sentence,
        "$GPZDA,120000.00,01,01,2026,00,00*68",
    );
    Some(sd(
        Protocol::Iec61162450,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
