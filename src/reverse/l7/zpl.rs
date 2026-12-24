//! Zebra Programming Language (ZPL II) (`zpl`) reverse decompiler.
//!
//! Standard: Zebra ZPL II Programming Guide (<https://www.zebra.com/content/dam/zebra_new_ia/en-us/manuals/printers/common/programming/zpl-zbi2-pm-en.pdf>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a structured `^XA^FOx,y^ADf,h,w^FDtext^FS[^PQqty]^XZ` label.
fn parse_structured_zpl(text: &str) -> Option<String> {
    let rest = text.strip_prefix("^XA^FO")?;
    let (fo, rest) = rest.split_once("^AD")?;
    let (x_s, y_s) = fo.split_once(',')?;
    let x: u32 = x_s.parse().ok()?;
    let y: u32 = y_s.parse().ok()?;

    let (ad, rest) = rest.split_once("^FD")?;
    let mut parts = ad.split(',');
    let orient_hw = parts.next()?;
    if orient_hw.len() < 2 {
        return None;
    }
    let (font, h_s) = orient_hw.split_at(1);
    let height: u16 = h_s.parse().ok()?;
    let width: u16 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }

    let (label_text, rest) = rest.split_once("^FS")?;
    let qty: u32 = if let Some(after_pq) = rest.strip_prefix("^PQ") {
        let qty_s = after_pq.strip_suffix("^XZ")?;
        qty_s.parse().ok()?
    } else if rest == "^XZ" {
        0
    } else {
        return None;
    };

    let mut tokens = String::from("zpl");
    push_if(&mut tokens, "x", x, 50);
    push_if(&mut tokens, "y", y, 50);
    push_str_if(&mut tokens, "font", font, "N");
    push_if(&mut tokens, "height", height, 36);
    push_if(&mut tokens, "width", width, 20);
    push_str_if(&mut tokens, "text", label_text, "Test");
    push_if(&mut tokens, "qty", qty, 0);
    Some(tokens)
}

/// Attempts to dissect a `zpl` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zpl(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(b"^XA") {
        return None;
    }
    let end = payload
        .windows(3)
        .position(|w| w == b"^XZ")
        .map_or(payload.len(), |i| i + 3);
    let label = core::str::from_utf8(payload.get(..end)?).ok()?;
    let residual = payload.get(end..)?;

    let tokens = parse_structured_zpl(label).unwrap_or_else(|| {
        let mut t = String::from("zpl");
        push_str_if(&mut t, "raw", label, "");
        t
    });

    Some(ProtocolDissection {
        protocol: Protocol::Zpl,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
