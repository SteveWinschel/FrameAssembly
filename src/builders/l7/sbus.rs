//! SAIA Ether-S-Bus (`sbus`) wire payload builder.
//!
//! Standard: Saia-Burgess Controls (Honeywell) Ether-S-Bus (PG5/PCD).

use alloc::vec::Vec;

use crate::ast::SbusSpec;
use crate::builders::WireContext;

/// Computes CRC-16/XMODEM (poly `0x1021`, init `0x0000`, non-reflected).
#[must_use]
pub(crate) fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if (crc & 0x8000) != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Builds a `sbus` wire payload from `spec` and `payload_bytes`.
pub fn build_sbus_payload(
    _ctx: &WireContext<'_>,
    spec: &SbusSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let proto = spec.proto.unwrap_or(0);
    let seqnum = spec.seqnum.unwrap_or(1);
    let attr = spec.attr.unwrap_or(0);
    let dstaddr = spec.dstaddr.unwrap_or(1);
    let cmd = spec.cmd.unwrap_or(2);
    let cmdext = spec.cmdext.unwrap_or(0);
    let rcount = spec.rcount.unwrap_or(7);
    let wcount = spec.wcount.unwrap_or(0);
    let baseaddr = spec.baseaddr.unwrap_or(0);
    let blocktype = spec.blocktype.unwrap_or(0);
    let blocknr = spec.blocknr.unwrap_or(0);
    let nakcode = spec.nakcode.unwrap_or(0);
    let badcrc = spec.badcrc.unwrap_or(false);

    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.push(version);
    body.push(proto);
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.push(attr);

    if attr == 2 {
        body.extend_from_slice(&nakcode.to_be_bytes());
    } else {
        body.push(dstaddr);
        body.push(cmd);
        body.push(rcount);
        body.extend_from_slice(&baseaddr.to_be_bytes());
        if cmdext != 0 || wcount != 0 || blocktype != 0 || blocknr != 0 || nakcode != 0 {
            body.push(cmdext);
            body.push(wcount);
            body.push(blocktype);
            body.extend_from_slice(&blocknr.to_be_bytes());
            body.extend_from_slice(&nakcode.to_be_bytes());
        }
    }

    let total_len = body.len() + 2;
    body[0..4].copy_from_slice(&(total_len as u32).to_be_bytes());
    let mut crc = crc16_xmodem(&body);
    if badcrc {
        crc ^= 0xFFFF;
    }
    body.extend_from_slice(&crc.to_be_bytes());

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
