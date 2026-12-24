//! SICK CoLA A (ASCII Sensor Command Language) (`sickcolaa`) wire payload builder.
//!
//! Standard: SICK CoLA-A (SOPAS) Specification (TCP `2111`).

use crate::ast::SickcolaaSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Maps a lowercase CoLA command keyword to its 3-byte ASCII wire prefix.
fn cmdtype_bytes(val: &str) -> &'static [u8] {
    match val {
        "srn" => b"sRN",
        "swn" => b"sWN",
        "smn" => b"sMN",
        "sen" => b"sEN",
        "sra" => b"sRA",
        "swa" => b"sWA",
        "sma" => b"sMA",
        "sea" => b"sEA",
        "ssn" => b"sSN",
        "sfa" => b"sFA",
        _ => b"sRN",
    }
}

/// Builds a `sickcolaa` wire payload from `spec` and `payload_bytes`.
pub fn build_sickcolaa_payload(
    _ctx: &WireContext<'_>,
    spec: &SickcolaaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let stx = spec.stx.unwrap_or(2);
    let etx = spec.etx.unwrap_or(3);
    let mut out = Vec::with_capacity(64 + payload_bytes.len());
    out.push(stx);
    if let Some(raw) = spec.raw.filter(|s| !s.is_empty()) {
        out.extend_from_slice(raw.as_bytes());
    } else {
        let ct = spec.cmdtype.unwrap_or("srn");
        out.extend_from_slice(cmdtype_bytes(ct));
        out.push(b' ');
        let mut s = alloc::string::String::new();
        if ct == "sfa" && spec.faultcode.is_some() {
            let _ = write!(s, "{:X}", spec.faultcode.unwrap_or(0));
        } else {
            s.push_str(spec.command.unwrap_or("LMDscandata"));
            if let Some(idx) = spec.index.filter(|&v| v != 0) {
                let _ = write!(s, " {idx:X}");
            }
            if let Some(ul) = spec.userlevel.filter(|&v| v != 0) {
                let _ = write!(s, " {ul:02X}");
            }
            if let Some(pw) = spec.passwordhash.as_deref().filter(|b| !b.is_empty()) {
                s.push(' ');
                for &b in pw {
                    let _ = write!(s, "{b:02X}");
                }
            }
            if let Some(args) = spec.args.filter(|a| !a.is_empty()) {
                s.push(' ');
                s.push_str(args);
            }
        }
        out.extend_from_slice(s.as_bytes());
    }
    out.push(etx);
    out.extend_from_slice(payload_bytes);
    out
}
