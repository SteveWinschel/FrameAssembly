//! SAP RFC / Gateway Protocol (`saprfc`) wire payload builder.
//!
//! Standard: SAP Gateway / Remote Function Call (RFC/CPIC).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::SaprfcSpec;
use crate::builders::WireContext;

/// Default zero-modifier `saprfc` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x02, 0x01, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Copies ASCII bytes into a fixed-size NUL-padded field.
fn write_fixed_str(dst: &mut [u8], value: &str) {
    let bytes = value.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
}

/// Builds a `saprfc` wire payload from `spec` and `payload_bytes`.
pub fn build_saprfc_payload(
    _ctx: &WireContext<'_>,
    spec: &SaprfcSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SaprfcSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let tp = spec.tp.unwrap_or("");
    let tp_bytes = tp.as_bytes();
    let tp_len = tp_bytes.len().min(64);
    let params = spec.params.as_deref().unwrap_or(&[]);
    let extra_tp = tp_len.saturating_sub(32);

    let mut out = alloc::vec![0u8; 62];
    out[0] = spec.version.unwrap_or(2);
    out[1] = spec.reqtype.unwrap_or(1);
    let ip = match spec.address {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [10, 0, 0, 1],
    };
    out[2..6].copy_from_slice(&ip);
    out[6] = spec.cancel.unwrap_or(0);
    write_fixed_str(&mut out[7..15], spec.lu.unwrap_or(""));
    write_fixed_str(&mut out[15..23], spec.convid.unwrap_or(""));
    out[23] = spec.cmdapp.unwrap_or(0);
    out[24] = spec.info.unwrap_or(0);
    out[25..29].copy_from_slice(&spec.errcode.unwrap_or(0).to_be_bytes());
    if tp_len > 0 {
        let first = tp_len.min(32);
        out[29..29 + first].copy_from_slice(&tp_bytes[..first]);
        out[61] = tp_len as u8;
        if extra_tp > 0 {
            out.extend_from_slice(&tp_bytes[32..tp_len]);
        }
    }
    out.extend_from_slice(params);
    out.extend_from_slice(payload_bytes);
    out
}
