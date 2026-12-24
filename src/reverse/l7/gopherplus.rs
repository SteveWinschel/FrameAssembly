//! Gopher+ Extension Protocol (`gopherplus`) reverse decompiler.
//!
//! Standard: Gopher+ Specification (<https://gopherproxy.meulie.net/gopher.floodgap.com/0/gopher/tech/Gopher+>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `gopherplus` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gopherplus(payload: &[u8]) -> Option<ProtocolDissection> {
    // Strictly ordered before gopher on TCP 70.
    if find_subslice(payload, b"\t+").is_none()
        && find_subslice(payload, b"\t$").is_none()
        && find_subslice(payload, b"\t!").is_none()
    {
        return None;
    }
    let crlf = find_subslice(payload, b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let cols: Vec<&str> = line.split('\t').collect();
    let mut t = String::from("gopherplus");
    match cols.len() {
        5 => {
            let it = cols[0].get(0..1)?;
            let display = cols[0].get(1..)?;
            push_str_if(&mut t, "itemtype", it, "0");
            push_str_if(&mut t, "display", display, "");
            push_str_if(&mut t, "selector", cols[1], "/doc");
            push_str_if(&mut t, "hosthdr", cols[2], "");
            push_if(&mut t, "portnum", cols[3].parse::<u16>().ok()?, 70);
            push_str_if(&mut t, "plusflag", cols[4], "+");
        }
        3 => {
            push_str_if(&mut t, "selector", cols[0], "/doc");
            push_str_if(&mut t, "search", cols[1], "");
            push_str_if(&mut t, "plusflag", cols[2], "+");
        }
        2 => {
            push_str_if(&mut t, "selector", cols[0], "/doc");
            push_str_if(&mut t, "plusflag", cols[1], "+");
        }
        _ => return None,
    }

    let mut pos = crlf + 2;
    let rest = payload.get(pos..)?;
    if let Ok(rest_str) = core::str::from_utf8(rest) {
        let mut cursor = rest_str;
        while let Some(end_rel) = cursor.find("\r\n") {
            let ln = &cursor[..end_rel];
            if let Some(admin) = ln.strip_prefix("+ADMIN: ") {
                push_str_if(&mut t, "admin", admin, "");
                pos += end_rel + 2;
                cursor = &cursor[end_rel + 2..];
            } else if let Some(views) = ln.strip_prefix("+VIEWS: ") {
                push_str_if(&mut t, "views", views, "");
                pos += end_rel + 2;
                cursor = &cursor[end_rel + 2..];
            } else {
                break;
            }
        }
    }
    Some(sd(
        Protocol::Gopherplus,
        t,
        payload.get(pos..).unwrap_or(&[]).to_vec(),
    ))
}
