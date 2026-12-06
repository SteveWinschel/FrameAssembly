//! ZigBee Encapsulation Protocol v2 (ZEPv2) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `zep` UDP packets on port `17754`.
//! It validates the `"EX\x02"` ZEPv2 prefix, handles Type 2 `ack` headers and Type 1 `Data`
//! headers carrying IEEE 802.15.4 Data frames with strict CRC-16-CCITT FCS verification, and
//! recovers `channel`, `deviceid`, `lqi`, `seqnum`, `panid`, and inner MAC payload bytes.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::{checked_be_u16, checked_be_u32};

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

/// Dissects a ZEPv2 packet over UDP or universal carriers on port `17754`.
pub(crate) fn dissect_zep(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Udp || transport.is_universal_carrier())
        || !(src_port == 17754 || dst_port == 17754)
        || payload.len() < 8
    {
        return None;
    }

    if !payload.starts_with(b"EX\x02") {
        return None;
    }

    if payload[3] == 0x02 {
        let seq_num = checked_be_u32(payload, 4)?;
        let mut tokens = String::from("zep ack");
        push_if(&mut tokens, "seqnum", seq_num, 1);
        return Some(ProtocolDissection {
            protocol: Protocol::Zep,
            tokens,
            residual_payload: payload.get(8..)?.to_vec(),
            explicit_transport: None,
        });
    }

    if payload[3] != 0x01 || payload.len() < 32 + 11 {
        return None;
    }

    let channel = payload[4];
    let device_id = checked_be_u16(payload, 5)?;
    let lqi_mode = payload[7];
    let lqi = payload[8];
    let ts_bytes = payload.get(9..17)?;
    let seq_num = checked_be_u32(payload, 17)?;
    let res_bytes = payload.get(21..31)?;
    let mac_len = payload[31] as usize;
    if lqi_mode != 0x01
        || ts_bytes != [0u8; 8]
        || res_bytes != [0u8; 10]
        || mac_len < 11
        || payload.len() != 32usize.checked_add(mac_len)?
    {
        return None;
    }

    let mac = payload.get(32..)?;
    let body_no_fcs = mac.get(..mac_len - 2)?;
    let fcs = mac.get(mac_len - 2..)?;
    if fcs != ieee802154_fcs(body_no_fcs) {
        return None;
    }

    if body_no_fcs.get(..2) != Some(&0x8841u16.to_le_bytes())
        || body_no_fcs[2] != (seq_num & 0xFF) as u8
        || body_no_fcs.get(5..7) != Some(&0xFFFFu16.to_le_bytes())
        || body_no_fcs.get(7..9) != Some(&0x0001u16.to_le_bytes())
    {
        return None;
    }

    let pan_id = u16::from_le_bytes([body_no_fcs[3], body_no_fcs[4]]);
    let extra = body_no_fcs.get(9..)?.to_vec();

    let mut tokens = String::from("zep");
    push_if(&mut tokens, "channel", channel, 11);
    push_if(&mut tokens, "deviceid", device_id, 1);
    push_if(&mut tokens, "lqi", lqi, 200);
    push_if(&mut tokens, "seqnum", seq_num, 1);
    push_if(&mut tokens, "panid", pan_id, 0x1234);

    let _ = Vec::<u8>::new();
    Some(ProtocolDissection {
        protocol: Protocol::Zep,
        tokens,
        residual_payload: extra,
        explicit_transport: None,
    })
}
