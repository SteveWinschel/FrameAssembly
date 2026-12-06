//! ZigBee Encapsulation Protocol v2 (ZEPv2) Layer 7 wire payload builder.
//!
//! This module serializes [`ZepSpec`] into ZEPv2 UDP frames targeting port `17754`. When `ack`
//! is specified it emits the compact 8-byte Type 2 acknowledgment; otherwise it writes the
//! 32-byte ZEPv2 Type 1 capture header followed by a valid IEEE 802.15.4 Data frame carrying a
//! computed ITU-T CRC-16-CCITT Frame Check Sequence (`panid`, short addresses, optional payload).

use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Computes the little-endian IEEE 802.15.4 CRC-16-CCITT (`x^16 + x^12 + x^5 + 1`) FCS.
fn ieee802154_fcs(frame: &[u8]) -> [u8; 2] {
    let mut crc = 0u16;
    for &b in frame {
        let q = (crc ^ u16::from(b)) & 0x0F;
        crc = (crc >> 4) ^ q.wrapping_mul(0x1081);
        let q2 = (crc ^ u16::from(b >> 4)) & 0x0F;
        crc = (crc >> 4) ^ q2.wrapping_mul(0x1081);
    }
    crc.to_le_bytes()
}

/// Builds a ZEPv2 `Data` (`type = 1`) or `Ack` (`type = 2`) UDP payload.
pub fn build_zep_payload(_ctx: &WireContext, spec: &ZepSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let seq_num = spec.seq_num.unwrap_or(1);

    if spec.is_ack {
        let mut out = Vec::with_capacity(8 + payload_bytes.len());
        out.extend_from_slice(b"EX");
        out.push(0x02);
        out.push(0x02);
        out.extend_from_slice(&seq_num.to_be_bytes());
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let channel = spec.channel.unwrap_or(11);
    let device_id = spec.device_id.unwrap_or(1);
    let lqi = spec.lqi.unwrap_or(200);
    let pan_id = spec.pan_id.unwrap_or(0x1234);

    let max_body = 125usize.saturating_sub(9);
    let extra = &payload_bytes[..payload_bytes.len().min(max_body)];
    let mut mac = Vec::with_capacity(9 + extra.len() + 2);
    mac.extend_from_slice(&0x8841u16.to_le_bytes());
    mac.push((seq_num & 0xFF) as u8);
    mac.extend_from_slice(&pan_id.to_le_bytes());
    mac.extend_from_slice(&0xFFFFu16.to_le_bytes());
    mac.extend_from_slice(&0x0001u16.to_le_bytes());
    mac.extend_from_slice(extra);
    let fcs = ieee802154_fcs(&mac);
    mac.extend_from_slice(&fcs);

    let mut out = Vec::with_capacity(32 + mac.len());
    out.extend_from_slice(b"EX");
    out.push(0x02);
    out.push(0x01);
    out.push(channel);
    out.extend_from_slice(&device_id.to_be_bytes());
    out.push(0x01);
    out.push(lqi);
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&seq_num.to_be_bytes());
    out.extend_from_slice(&[0u8; 10]);
    out.push(mac.len() as u8);
    out.extend_from_slice(&mac);
    out
}
