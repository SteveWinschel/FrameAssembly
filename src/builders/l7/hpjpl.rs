//! HP Printer Job Language (PJL) (`hpjpl`) Layer 7 wire payload builder.
//!
//! Standard: HP PJL Technical Reference Manual (<https://developers.hp.com/system/files/PJL_Technical_Reference_Manual.pdf>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::HpjplSpec;
use crate::builders::WireContext;

/// Builds an `hpjpl` wire payload from `spec` and `payload_bytes`.
pub fn build_hpjpl_payload(
    _ctx: &WireContext<'_>,
    spec: &HpjplSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if let Some(raw) = spec.raw
        && !raw.is_empty()
    {
        let decoded =
            crate::parser::ident::unescape_bytes(raw).unwrap_or_else(|_| raw.as_bytes().to_vec());
        let mut out = Vec::with_capacity(decoded.len() + payload_bytes.len());
        out.extend_from_slice(&decoded);
        out.extend_from_slice(payload_bytes);
        return out;
    }
    let mut line = String::new();
    if spec.uel.unwrap_or(true) {
        line.push_str("\x1B%-12345X");
    }
    let cmd = spec.command.unwrap_or("INFO");
    let var = spec.variable.unwrap_or("ID");
    let val = spec.value.unwrap_or("");
    let _ = write!(line, "@PJL {cmd}");
    if !var.is_empty() {
        let _ = write!(line, " {var}");
    }
    if !val.is_empty() {
        let _ = write!(line, "={val}");
    }
    line.push_str("\r\n");

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
