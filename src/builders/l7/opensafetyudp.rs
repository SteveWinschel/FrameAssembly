//! openSAFETY over UDP (`opensafetyudp`) wire payload builder.
//!
//! Standard: IEC 61784-3 / EPSG DS 309 (openSAFETY over UDP).

use alloc::vec::Vec;

use crate::ast::OpensafetyudpSpec;
use crate::builders::WireContext;

/// Computes CRC-8/AUTOSAR (poly `0x2F`, init `0x00`) matching openSAFETY short frames.
#[must_use]
pub(crate) fn crc8_opensafety(data: &[u8]) -> u8 {
    let mut crc: u8 = 0x00;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if (crc & 0x80) != 0 {
                (crc << 1) ^ 0x2F
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Builds an `opensafetyudp` wire payload from `spec` and `payload_bytes`.
pub fn build_opensafetyudp_payload(
    _ctx: &WireContext<'_>,
    spec: &OpensafetyudpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0);
    let cyclic = spec.cyclic.unwrap_or(true);
    let counter = spec.counter.unwrap_or(1);
    let sender = spec.sender.unwrap_or(1);
    let datapoint = spec.datapoint.unwrap_or(1);
    let saddr = spec.saddr.unwrap_or(1) & 0x03ff;
    let domain = spec.domain.unwrap_or(1) & 0x03ff;
    let msgtype = spec.msgtype.unwrap_or(0x30) & 0x3f;
    let ct = spec.ct.unwrap_or(0);
    let mut udid = [0u8; 6];
    if let Some(src) = &spec.udid {
        let n = src.len().min(6);
        udid[..n].copy_from_slice(&src[..n]);
    }
    let safetydata = spec.safetydata.as_deref().unwrap_or(&[]);

    let has_inner = !safetydata.is_empty()
        || saddr != 1
        || domain != 1
        || msgtype != 0x30
        || ct != 0
        || udid != [0u8; 6];

    let mut inner = Vec::new();
    if has_inner {
        let dlen = safetydata.len().min(254);
        inner.reserve(14 + dlen);
        inner.push((saddr & 0xff) as u8);
        inner.push((msgtype << 2) | (((saddr >> 8) & 0x03) as u8));
        inner.push(dlen as u8);
        inner.extend_from_slice(&ct.to_le_bytes());
        inner.extend_from_slice(&domain.to_le_bytes());
        inner.extend_from_slice(&udid);
        inner.extend_from_slice(&safetydata[..dlen]);
        let crc = crc8_opensafety(&inner);
        inner.push(crc);
    }

    let inner_len = u16::try_from(inner.len()).unwrap_or(u16::MAX);
    let mut body = Vec::with_capacity(12 + inner.len() + payload_bytes.len());
    body.push(version);
    body.push(u8::from(cyclic));
    body.extend_from_slice(&counter.to_le_bytes());
    body.extend_from_slice(&sender.to_le_bytes());
    body.extend_from_slice(&datapoint.to_le_bytes());
    body.extend_from_slice(&inner_len.to_le_bytes());
    body.extend_from_slice(&inner);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
