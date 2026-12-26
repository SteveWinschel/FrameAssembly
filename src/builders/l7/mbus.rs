//! Wired M-Bus (EN 13757-2/-3) over TCP (`mbus`) Layer 7 wire payload builder.
//!
//! Standard: EN 13757-2 / M-Bus Doc (<https://m-bus.com/documentation>).

use alloc::vec::Vec;

use crate::ast::MbusSpec;
use crate::builders::WireContext;

/// Computes the EN 13757-2 8-bit wrapping additive checksum.
pub(crate) fn mbus_checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// Builds a `mbus` wire payload from `spec` and `payload_bytes`.
pub fn build_mbus_payload(
    _ctx: &WireContext<'_>,
    spec: &MbusSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ft = spec.frametype.unwrap_or("long");
    let ctrl = spec.ctrl.unwrap_or(0x08);
    let addr = spec.addr.unwrap_or(1);
    let mut body = Vec::with_capacity(32 + payload_bytes.len());
    if ft.eq_ignore_ascii_case("single") {
        body.push(0xE5);
    } else if ft.eq_ignore_ascii_case("short") {
        let ck = spec.checksum.unwrap_or_else(|| ctrl.wrapping_add(addr));
        body.extend_from_slice(&[0x10, ctrl, addr, ck, 0x16]);
    } else {
        let userdata = spec.userdata.as_deref().unwrap_or(&[]);
        let mut inner = Vec::with_capacity(15 + userdata.len());
        inner.push(ctrl);
        inner.push(addr);
        inner.push(spec.ci.unwrap_or(0x72));
        inner.extend_from_slice(&spec.ident.unwrap_or(0x1234_5678).to_le_bytes());
        inner.extend_from_slice(&spec.manuf.unwrap_or(0x11A5).to_le_bytes());
        inner.push(spec.mbusver.unwrap_or(1));
        inner.push(spec.devtype.unwrap_or(7));
        inner.push(spec.accessno.unwrap_or(1));
        inner.push(spec.status.unwrap_or(0));
        inner.extend_from_slice(&[0x00, 0x00]);
        inner.extend_from_slice(userdata);
        let len_byte = inner.len().min(255) as u8;
        let ck = spec.checksum.unwrap_or_else(|| mbus_checksum(&inner));
        body.extend_from_slice(&[0x68, len_byte, len_byte, 0x68]);
        body.extend_from_slice(&inner);
        body.push(ck);
        body.push(0x16);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
