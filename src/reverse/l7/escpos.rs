//! Epson ESC/POS Thermal Receipt Printer (`escpos`) reverse decompiler.
//!
//! Standard: Epson ESC/POS Application Programming Guide (<https://download4.epson.biz/sec_pubs/pos/reference_en/escpos/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `escpos` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_escpos(payload: &[u8]) -> Option<ProtocolDissection> {
    // Disjoint from hpjpl (ESC %-12345X@PJL), zpl (^XA), and prometheus (HTTP) on TCP 9100.
    let init_prefix = payload.starts_with(b"\x1B@");
    let alt_esc = (payload.starts_with(b"\x1Ba") || payload.starts_with(b"\x1BE"))
        && payload.ends_with(b"\x1DV\x00");
    if !init_prefix && !alt_esc {
        return None;
    }
    let mut pos = 0usize;
    let init = if payload.get(pos..pos + 2) == Some(b"\x1B@") {
        pos += 2;
        true
    } else {
        false
    };
    let mut align = 0u8;
    let mut bold = false;
    while pos + 3 <= payload.len() {
        if payload.get(pos..pos + 2) == Some(b"\x1Ba") {
            align = payload[pos + 2];
            pos += 3;
        } else if payload.get(pos..pos + 2) == Some(b"\x1BE") {
            bold = payload[pos + 2] != 0;
            pos += 3;
        } else {
            break;
        }
    }
    let text_start = pos;
    while pos < payload.len()
        && payload.get(pos..pos + 2) != Some(b"\x1Bd")
        && payload.get(pos..pos + 3) != Some(b"\x1DV\x00")
    {
        pos += 1;
    }
    let raw_text = payload.get(text_start..pos)?;
    let text_slice = raw_text.strip_suffix(b"\n").unwrap_or(raw_text);
    let text_str = core::str::from_utf8(text_slice).ok()?;

    let feed = if payload.get(pos..pos + 2) == Some(b"\x1Bd") && pos + 3 <= payload.len() {
        let n = payload[pos + 2];
        pos += 3;
        n
    } else {
        0
    };
    let cut = if payload.get(pos..pos + 3) == Some(b"\x1DV\x00") {
        pos += 3;
        true
    } else {
        false
    };

    let mut t = String::from("escpos");
    push_bool_if(&mut t, "init", init, true);
    push_if(&mut t, "align", align, 0);
    push_bool_if(&mut t, "bold", bold, false);
    push_bool_if(&mut t, "cut", cut, true);
    push_if(&mut t, "feed", feed, 0);
    push_str_if(&mut t, "text", text_str, "Receipt");
    Some(sd(
        Protocol::Escpos,
        t,
        payload.get(pos..).unwrap_or(&[]).to_vec(),
    ))
}
