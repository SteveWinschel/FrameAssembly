//! SICK CoLA B (Binary Sensor Command Language) (`sickcolab`) wire payload builder.
//!
//! Standard: SICK CoLA-B (SOPAS) Specification (TCP `2112`).

use crate::ast::SickcolabSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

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

/// Builds a `sickcolab` wire payload from `spec` and `payload_bytes`.
pub fn build_sickcolab_payload(
    _ctx: &WireContext<'_>,
    spec: &SickcolabSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut inner = Vec::new();
    if let Some(raw) = spec.raw.as_deref().filter(|b| !b.is_empty()) {
        inner.extend_from_slice(raw);
    } else {
        let ct = spec.cmdtype.unwrap_or("srn");
        inner.extend_from_slice(cmdtype_bytes(ct));
        inner.push(b' ');
        if ct == "sfa" && spec.faultcode.is_some() {
            inner.extend_from_slice(&spec.faultcode.unwrap_or(0).to_be_bytes());
        } else {
            inner.extend_from_slice(spec.command.unwrap_or("LMDscandat").as_bytes());
            if let Some(idx) = spec.index.filter(|&v| v != 0) {
                inner.extend_from_slice(&idx.to_be_bytes());
            }
            if let Some(ul) = spec.userlevel.filter(|&v| v != 0) {
                inner.push(ul);
            }
            if let Some(pw) = spec.passwordhash.as_deref().filter(|b| !b.is_empty()) {
                inner.extend_from_slice(pw);
            }
            if let Some(args) = spec.args.as_deref().filter(|b| !b.is_empty()) {
                inner.extend_from_slice(args);
            }
        }
    }

    let mut xor_byte = inner.iter().fold(0u8, |acc, &b| acc ^ b);
    if let Some(ov) = spec.checksumxor.filter(|&v| v != 0) {
        xor_byte = ov;
    } else if spec.badxor.unwrap_or(false) {
        xor_byte ^= 0xFF;
    }

    let mut out = Vec::with_capacity(9 + inner.len() + payload_bytes.len());
    out.extend_from_slice(&[0x02, 0x02, 0x02, 0x02]);
    out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    out.extend_from_slice(&inner);
    out.push(xor_byte);
    out.extend_from_slice(payload_bytes);
    out
}
