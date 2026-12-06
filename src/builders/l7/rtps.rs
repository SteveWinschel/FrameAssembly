//! OMG Data Distribution Service Real-Time Publish-Subscribe (`rtps`, UDP `7400`) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic OMG DDSI-RTPS v2.3 packets from [`RtpsSpec`]. Every
//! packet starts with the 20-byte RTPS header (`RTPS` magic, version `2.3`, vendor ID `0x010F`,
//! 12-byte `guidPrefix`) followed by a little-endian submessage (`DATA` `0x15` default,
//! `HEARTBEAT` `0x07`, `ACKNACK` `0x06`, `GAP` `0x08`, `INFO_TS` `0x09`, or `INFO_DST` `0x0E`)
//! with valid `octetsToNextHeader` framing and 64-bit `SequenceNumber_t` encoding.
//!
//! Canonical `.frasm` syntax:
//! `a -> b rtps [data|heartbeat|acknack|gap|infots|infodst] [guidprefix <hex>] [readerid <u32>] [writerid <u32>] [seqnum <u64>]`

use alloc::vec::Vec;

use crate::ast::RtpsSpec;
use crate::builders::WireContext;

/// Default 12-byte RTPS `guidPrefix` (`010f00010000000000000001`).
pub(crate) const DEFAULT_GUID_PREFIX: [u8; 12] = [
    0x01, 0x0F, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// Default target `INFO_DST` 12-byte `guidPrefix` (`010f00020000000000000002`).
pub(crate) const DEFAULT_INFO_DST_PREFIX: [u8; 12] = [
    0x01, 0x0F, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// Default RTPS Reader EntityId (`0x0000_0104`: user-defined reader with key).
pub(crate) const DEFAULT_READER_ID: u32 = 0x0000_0104;

/// Default RTPS Writer EntityId (`0x0000_0103`: user-defined writer with key).
pub(crate) const DEFAULT_WRITER_ID: u32 = 0x0000_0103;

/// Encodes a 64-bit RTPS `SequenceNumber_t` (`high: i32`, `low: u32`) in little-endian order.
fn push_rtps_seqnum_le(out: &mut Vec<u8>, seq: u64) {
    let high = (seq >> 32) as u32 as i32;
    let low = seq as u32;
    out.extend_from_slice(&high.to_le_bytes());
    out.extend_from_slice(&low.to_le_bytes());
}

/// Normalizes an optional byte slice into an exact 12-byte `guidPrefix`.
fn normalize_guid_prefix(raw: Option<&[u8]>) -> [u8; 12] {
    let mut out = DEFAULT_GUID_PREFIX;
    if let Some(bytes) = raw {
        out = [0u8; 12];
        let copy_len = bytes.len().min(12);
        out[..copy_len].copy_from_slice(&bytes[..copy_len]);
    }
    out
}

/// Builds an OMG DDSI-RTPS v2.3 wire payload for UDP port `7400`.
///
/// Syntax mapping: `rtps [data|heartbeat|acknack|gap|infots|infodst] [guidprefix <hex>] [readerid <u32>] [writerid <u32>] [seqnum <u64>]`
#[doc(alias = "RTPS")]
#[doc(alias = "DDS")]
#[doc(alias = "7400")]
pub fn build_rtps_payload(
    _ctx: &WireContext<'_>,
    spec: &RtpsSpec<'_>,
    payload: &[u8],
) -> Vec<u8> {
    let guid_prefix = normalize_guid_prefix(spec.guid_prefix.as_deref());
    let reader_id = spec.reader_id.unwrap_or(DEFAULT_READER_ID);
    let writer_id = spec.writer_id.unwrap_or(DEFAULT_WRITER_ID);
    let seq_num = spec.seq_num.unwrap_or(1);
    let mode = spec.msg_type.unwrap_or("data");

    let mut sm_body = Vec::with_capacity(32 + payload.len());
    let (sm_id, flags): (u8, u8) = match mode {
        "heartbeat" => {
            sm_body.extend_from_slice(&reader_id.to_be_bytes());
            sm_body.extend_from_slice(&writer_id.to_be_bytes());
            push_rtps_seqnum_le(&mut sm_body, seq_num); // firstSN
            push_rtps_seqnum_le(&mut sm_body, seq_num); // lastSN
            sm_body.extend_from_slice(&1u32.to_le_bytes()); // count
            (0x07, 0x01)
        }
        "acknack" => {
            sm_body.extend_from_slice(&reader_id.to_be_bytes());
            sm_body.extend_from_slice(&writer_id.to_be_bytes());
            push_rtps_seqnum_le(&mut sm_body, seq_num); // readerSNState.bitmapBase
            sm_body.extend_from_slice(&0u32.to_le_bytes()); // numBits = 0
            sm_body.extend_from_slice(&1u32.to_le_bytes()); // count
            (0x06, 0x01)
        }
        "gap" => {
            sm_body.extend_from_slice(&reader_id.to_be_bytes());
            sm_body.extend_from_slice(&writer_id.to_be_bytes());
            push_rtps_seqnum_le(&mut sm_body, seq_num); // gapStart
            push_rtps_seqnum_le(&mut sm_body, seq_num.saturating_add(1)); // gapList.bitmapBase
            sm_body.extend_from_slice(&0u32.to_le_bytes()); // numBits = 0
            (0x08, 0x01)
        }
        "infots" => {
            sm_body.extend_from_slice(&1_700_000_000i32.to_le_bytes()); // seconds
            sm_body.extend_from_slice(&0u32.to_le_bytes()); // fraction
            (0x09, 0x01)
        }
        "infodst" => {
            sm_body.extend_from_slice(&DEFAULT_INFO_DST_PREFIX);
            (0x0E, 0x01)
        }
        _ => {
            sm_body.extend_from_slice(&0u16.to_le_bytes()); // extraFlags
            sm_body.extend_from_slice(&16u16.to_le_bytes()); // octetsToInlineQos
            sm_body.extend_from_slice(&reader_id.to_be_bytes());
            sm_body.extend_from_slice(&writer_id.to_be_bytes());
            push_rtps_seqnum_le(&mut sm_body, seq_num);
            // CDR_LE encapsulation header (`0x0001` scheme + `0x0000` options) + payload
            sm_body.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
            if payload.is_empty() {
                sm_body.extend_from_slice(&[0u8; 4]);
            } else {
                sm_body.extend_from_slice(payload);
            }
            (0x15, 0x05)
        }
    };

    let octets_to_next = u16::try_from(sm_body.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(24 + sm_body.len());
    out.extend_from_slice(b"RTPS");
    out.extend_from_slice(&[0x02, 0x03]); // RTPS 2.3
    out.extend_from_slice(&[0x01, 0x0F]); // Vendor ID
    out.extend_from_slice(&guid_prefix);
    out.push(sm_id);
    out.push(flags);
    out.extend_from_slice(&octets_to_next.to_le_bytes());
    out.extend_from_slice(&sm_body);
    out
}
