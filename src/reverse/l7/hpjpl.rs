//! HP Printer Job Language (PJL) (`hpjpl`) reverse decompiler.
//!
//! Standard: HP PJL Technical Reference Manual (<https://developers.hp.com/system/files/PJL_Technical_Reference_Manual.pdf>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect an `hpjpl` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hpjpl(payload: &[u8]) -> Option<ProtocolDissection> {
    // Disjoint from escpos (ESC @), zpl (^XA), and prometheus (HTTP) on TCP 9100.
    let (uel, after) = if let Some(rest) = payload.strip_prefix(b"\x1B%-12345X@PJL") {
        (true, rest)
    } else {
        let rest = payload.strip_prefix(b"@PJL")?;
        (false, rest)
    };
    let crlf = find_subslice(after, b"\r\n")?;
    let line = core::str::from_utf8(after.get(..crlf)?).ok()?.trim_start();
    let end = (if uel { 13 } else { 4 }) + crlf + 2;

    let mut t = String::from("hpjpl");
    push_bool_if(&mut t, "uel", uel, true);
    let (cmd, rest) = match line.find(' ') {
        Some(sp) => (&line[..sp], line[sp + 1..].trim_start()),
        None => (line, ""),
    };
    push_str_if(&mut t, "command", cmd, "INFO");
    if let Some(eq) = rest.find('=') {
        push_str_if(&mut t, "variable", &rest[..eq], "ID");
        push_str_if(&mut t, "value", &rest[eq + 1..], "");
    } else {
        push_str_if(&mut t, "variable", rest, "ID");
    }
    Some(sd(
        Protocol::Hpjpl,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
