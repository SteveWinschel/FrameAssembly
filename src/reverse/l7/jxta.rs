//! JXTA P2P (`jxta`) reverse decompiler.
//!
//! Standard: Project JXTA 2.0 Protocols Specification (TCP 9701).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect a `jxta` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_jxta(payload: &[u8]) -> Option<ProtocolDissection> {
    let after = payload.strip_prefix(b"JXTAHELLO ")?;
    let crlf = find_subslice(after, b"\r\n")?;
    let line = core::str::from_utf8(after.get(..crlf)?).ok()?;
    let cols: Vec<&str> = line.split(' ').collect();
    if cols.len() != 5 {
        return None;
    }
    let noprop = cols[3] == "1";
    let mut t = String::from("jxta");
    push_str_if(&mut t, "dstaddr", cols[0], "urn:jxta:uuid-1");
    push_str_if(&mut t, "pubaddr", cols[1], "urn:jxta:uuid-2");
    push_str_if(&mut t, "peerid", cols[2], "urn:jxta:uuid-3");
    push_bool_if(&mut t, "noprop", noprop, false);
    push_str_if(&mut t, "msgver", cols[4], "3.0");
    let end = 10 + crlf + 2;
    Some(sd(
        Protocol::Jxta,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
