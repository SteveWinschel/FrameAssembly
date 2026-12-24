//! Zebra Programming Language (ZPL II) (`zpl`) Layer 7 wire payload builder.
//!
//! Standard: Zebra ZPL II Programming Guide (<https://www.zebra.com/content/dam/zebra_new_ia/en-us/manuals/printers/common/programming/zpl-zbi2-pm-en.pdf>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::ZplSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zpl` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x5E, 0x58, 0x41, 0x5E, 0x46, 0x4F, 0x35, 0x30, 0x2C, 0x35, 0x30, 0x5E, 0x41, 0x44, 0x4E, 0x2C,
    0x33, 0x36, 0x2C, 0x32, 0x30, 0x5E, 0x46, 0x44, 0x54, 0x65, 0x73, 0x74, 0x5E, 0x46, 0x53, 0x5E,
    0x58, 0x5A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `zpl` wire payload from `spec` and `payload_bytes`.
pub fn build_zpl_payload(
    _ctx: &WireContext<'_>,
    spec: &ZplSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ZplSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    if let Some(raw) = spec.raw
        && !raw.is_empty()
    {
        let text = dec(raw);
        let mut out = Vec::with_capacity(text.len() + payload_bytes.len());
        out.extend_from_slice(text.as_bytes());
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let x = spec.x.unwrap_or(50);
    let y = spec.y.unwrap_or(50);
    let font = spec.font.map(dec).unwrap_or_else(|| String::from("N"));
    let height = spec.height.unwrap_or(36);
    let width = spec.width.unwrap_or(20);
    let text = spec.text.map(dec).unwrap_or_else(|| String::from("Test"));
    let qty = spec.qty.unwrap_or(0);

    let mut rendered = String::with_capacity(48 + text.len());
    let _ = write!(
        rendered,
        "^XA^FO{x},{y}^AD{font},{height},{width}^FD{text}^FS"
    );
    if qty != 0 {
        let _ = write!(rendered, "^PQ{qty}");
    }
    rendered.push_str("^XZ");

    let mut out = Vec::with_capacity(rendered.len() + payload_bytes.len());
    out.extend_from_slice(rendered.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
