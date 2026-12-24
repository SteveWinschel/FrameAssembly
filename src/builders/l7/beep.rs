//! Blocks Extensible Exchange Protocol (BEEP) (`beep`) wire builder.
//!
//! Standard: RFC 3080 (IANA TCP 10288).

use crate::ast::BeepSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Builds a `beep` wire payload from `spec` and `payload_bytes`.
pub fn build_beep_payload(
    _ctx: &WireContext<'_>,
    spec: &BeepSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or("RPY");
    let ch = spec.channel.unwrap_or(0);
    let msgno = spec.msgno.unwrap_or(0);
    let more = spec.more.unwrap_or(".");
    let seqno = spec.seqno.unwrap_or(0);
    let mime = spec.mime;
    let frame_body = spec.body.unwrap_or("");
    let computed_size = if let Some(sz) = spec.size {
        sz
    } else if mime.is_some() || !frame_body.is_empty() {
        let mime_len = mime.map(|m| 16 + m.len() + 4).unwrap_or(0);
        (mime_len + frame_body.len()) as u32
    } else {
        10
    };
    let mut s = alloc::string::String::with_capacity(64);
    if msgtype == "SEQ" {
        let _ = write!(
            s,
            "SEQ {ch} {seqno} {}\r\n",
            spec.windowsize.unwrap_or(4096)
        );
    } else if msgtype == "ANS" {
        let _ = write!(
            s,
            "ANS {ch} {msgno} {more} {seqno} {computed_size} {}\r\n",
            spec.ansno.unwrap_or(0)
        );
        if let Some(m) = mime {
            let _ = write!(s, "Content-Type: {m}\r\n\r\n");
        }
        s.push_str(frame_body);
        s.push_str("END\r\n");
    } else {
        let _ = write!(
            s,
            "{msgtype} {ch} {msgno} {more} {seqno} {computed_size}\r\n"
        );
        if let Some(m) = mime {
            let _ = write!(s, "Content-Type: {m}\r\n\r\n");
        }
        s.push_str(frame_body);
        s.push_str("END\r\n");
    }
    let mut body = Vec::with_capacity(s.len() + payload_bytes.len());
    body.extend_from_slice(s.as_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
