//! Open Supervised Device Protocol (SIA OSDP v2.2) (`osdp`) Layer 7 wire payload builder.
//!
//! Standard: SIA OSDP v2.2 / IEC 60839-11-5 (<https://www.securityindustry.org/industry-standards/osdp/>).

use alloc::vec::Vec;

use crate::ast::OsdpSpec;
use crate::builders::WireContext;

/// Computes the SIA OSDP CRC-16 (poly `0x1021`, init `0x1D0F`, MSB-first).
pub(crate) fn crc16_osdp(data: &[u8]) -> u16 {
    let mut crc = 0x1D0Fu16;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Computes the SIA OSDP 8-bit two's-complement checksum.
pub(crate) fn cksum8_osdp(data: &[u8]) -> u8 {
    let sum = data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

/// Builds a `osdp` wire payload from `spec` and `payload_bytes`.
pub fn build_osdp_payload(
    _ctx: &WireContext<'_>,
    spec: &OsdpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let usecrc = spec.usecrc.unwrap_or(true);
    let scb = spec.scb.unwrap_or(false);
    let cmddata = spec.cmddata.as_deref().unwrap_or(&[]);
    let scb_len = if scb { 2 } else { 0 };
    let chk_len = if usecrc { 2 } else { 1 };
    let total = (5 + scb_len + 1 + cmddata.len() + chk_len).min(u16::MAX as usize) as u16;
    let pktlen = spec.pktlen.unwrap_or(total);
    let ctrl = (spec.seqno.unwrap_or(0) & 0x03) | (u8::from(usecrc) << 2) | (u8::from(scb) << 3);
    let mut body = Vec::with_capacity(total as usize + payload_bytes.len());
    body.push(spec.som.unwrap_or(0x53));
    body.push(spec.addr.unwrap_or(0));
    body.extend_from_slice(&pktlen.to_le_bytes());
    body.push(ctrl);
    if scb {
        body.extend_from_slice(&[0x02, 0x00]);
    }
    body.push(spec.cmd.unwrap_or(0x60));
    body.extend_from_slice(cmddata);
    if usecrc {
        let crc = spec.checkval.unwrap_or_else(|| crc16_osdp(&body));
        body.extend_from_slice(&crc.to_le_bytes());
    } else {
        let ck = spec
            .checkval
            .map_or_else(|| cksum8_osdp(&body), |v| v as u8);
        body.push(ck);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
