//! Gopher (`gopher`) reverse decompiler.
//!
//! Standard: RFC 1436.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `gopher` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gopher(payload: &[u8]) -> Option<ProtocolDissection> {
    // Strictly ordered after gopherplus on TCP 70.
    if find_subslice(payload, b"\t+").is_some()
        || find_subslice(payload, b"\t$").is_some()
        || find_subslice(payload, b"\t!").is_some()
    {
        return None;
    }
    let crlf = find_subslice(payload, b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let mut t = String::from("gopher");
    let cols: alloc::vec::Vec<&str> = line.split('\t').collect();
    if cols.len() >= 4 && !cols[0].is_empty() {
        let ch = cols[0].chars().next()?;
        let itemtype = u8::try_from(u32::from(ch)).ok()?;
        let display = cols[0].get(ch.len_utf8()..)?;
        let selector = cols[1];
        let serverhost = cols[2];
        let port = cols[3].parse::<u16>().ok()?;
        push_bool_if(&mut t, "directory", true, false);
        push_if(&mut t, "itemtype", itemtype, b'1');
        push_str_if(&mut t, "display", display, "Home");
        push_str_if(&mut t, "selector", selector, "/");
        push_str_if(&mut t, "serverhost", serverhost, "gopher.example");
        push_if(&mut t, "port", port, 70);
    } else if cols.len() == 2 {
        push_str_if(&mut t, "selector", cols[0], "/");
        push_str_if(&mut t, "search", cols[1], "");
    } else {
        push_str_if(&mut t, "selector", line, "/");
    }
    Some(sd(
        Protocol::Gopher,
        t,
        payload.get(crlf + 2..).unwrap_or(&[]).to_vec(),
    ))
}
