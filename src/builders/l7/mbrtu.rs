//! Modbus RTU over TCP/UDP (`mbrtu`) Layer 7 wire payload builder.
//!
//! Standard: Modbus Serial Line Protocol v1.02 (RTU CRC-16 over TCP/UDP).

use alloc::vec::Vec;

use crate::ast::MbrtuSpec;
use crate::builders::WireContext;
use crate::builders::carriers::crc16_modbus;

/// Default zero-modifier `mbrtu` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0x00, 0x02, 0xC4, 0x0B];

/// Builds a `mbrtu` wire payload from `spec` and `payload_bytes`.
pub fn build_mbrtu_payload(
    _ctx: &WireContext<'_>,
    spec: &MbrtuSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == MbrtuSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let unitid = spec.unitid.unwrap_or(1);
    let func = spec.func.unwrap_or(3);
    let errcode = spec.errcode.unwrap_or(0);
    let isresp = spec.isresponse.unwrap_or(false);
    let mut out = Vec::with_capacity(8 + payload_bytes.len());
    out.push(unitid);
    if errcode != 0 {
        out.push(func | 0x80);
        out.push(errcode);
    } else if isresp {
        out.push(func);
        out.push(2);
        out.extend_from_slice(&spec.count.unwrap_or(2).to_be_bytes());
    } else {
        out.push(func);
        out.extend_from_slice(&spec.addr.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.count.unwrap_or(2).to_be_bytes());
    }
    let crc = spec
        .crc16
        .filter(|&c| c != 0)
        .unwrap_or_else(|| crc16_modbus(&out));
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
