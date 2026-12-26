//! Nasdaq SoupTCP v2.0 (`nasdaqsoup`) reverse decompiler.
//!
//! Standard: Nasdaq SoupTCP Version 2.0 Specification (LF-terminated ASCII).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect a `nasdaqsoup` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nasdaqsoup(payload: &[u8]) -> Option<ProtocolDissection> {
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let line = is_printable_ascii_str(payload.get(..lf)?)?;
    let mt = *line.as_bytes().first()?;
    let rest = line.get(1..)?;
    let mut t = String::from("nasdaqsoup");
    match mt {
        b'H' | b'R' | b'Z' => {
            if !rest.is_empty() {
                return None;
            }
            push_str_if(&mut t, "msgtype", line.get(..1)?, "H");
        }
        b'L' => {
            if rest.len() != 36 {
                return None;
            }
            push_str_if(&mut t, "msgtype", "L", "H");
            push_str_if(&mut t, "username", rest.get(..6)?.trim_end(), "");
            push_str_if(&mut t, "password", rest.get(6..16)?.trim_end(), "");
            push_str_if(&mut t, "session", rest.get(16..26)?.trim_end(), "");
            push_str_if(&mut t, "seqnum", rest.get(26..36)?.trim_end(), "");
        }
        b'A' => {
            if rest.len() != 20 {
                return None;
            }
            push_str_if(&mut t, "msgtype", "A", "H");
            push_str_if(&mut t, "session", rest.get(..10)?.trim_end(), "");
            push_str_if(&mut t, "seqnum", rest.get(10..20)?.trim_end(), "");
        }
        b'J' => {
            if rest.len() != 1 {
                return None;
            }
            push_str_if(&mut t, "msgtype", "J", "H");
            push_str_if(&mut t, "rejectcode", rest, "");
        }
        b'S' | b'U' | b'+' => {
            push_str_if(&mut t, "msgtype", line.get(..1)?, "H");
            push_str_if(&mut t, "text", rest, "");
        }
        _ => return None,
    }
    Some(sd(
        Protocol::Nasdaqsoup,
        t,
        payload.get(lf.checked_add(1)?..)?.to_vec(),
    ))
}
