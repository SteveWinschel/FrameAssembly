//! Epson ESC/POS Thermal Receipt Printer (`escpos`) Layer 7 wire payload builder.
//!
//! Standard: Epson ESC/POS Application Programming Guide (<https://download4.epson.biz/sec_pubs/pos/reference_en/escpos/>).

use alloc::vec::Vec;

use crate::ast::EscposSpec;
use crate::builders::WireContext;

/// Builds an `escpos` wire payload from `spec` and `payload_bytes`.
pub fn build_escpos_payload(
    _ctx: &WireContext<'_>,
    spec: &EscposSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if let Some(raw) = spec.raw.as_deref()
        && !raw.is_empty()
    {
        let mut out = Vec::with_capacity(raw.len() + payload_bytes.len());
        out.extend_from_slice(raw);
        out.extend_from_slice(payload_bytes);
        return out;
    }
    let init = spec.init.unwrap_or(true);
    let align = spec.align.unwrap_or(0);
    let bold = spec.bold.unwrap_or(false);
    let cut = spec.cut.unwrap_or(true);
    let feed = spec.feed.unwrap_or(0);
    let text_bytes = match spec.text {
        Some(raw) => {
            crate::parser::ident::unescape_bytes(raw).unwrap_or_else(|_| raw.as_bytes().to_vec())
        }
        None => b"Receipt".to_vec(),
    };

    let mut out = Vec::with_capacity(24 + text_bytes.len() + payload_bytes.len());
    if init {
        out.extend_from_slice(&[0x1B, 0x40]);
    }
    if align != 0 {
        out.extend_from_slice(&[0x1B, 0x61, align]);
    }
    if bold {
        out.extend_from_slice(&[0x1B, 0x45, 0x01]);
    }
    if !text_bytes.is_empty() {
        out.extend_from_slice(&text_bytes);
        if !text_bytes.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    if feed != 0 {
        out.extend_from_slice(&[0x1B, 0x64, feed]);
    }
    if cut {
        out.extend_from_slice(&[0x1D, 0x56, 0x00]);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
