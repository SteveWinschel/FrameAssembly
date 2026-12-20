//! IEEE 1722 Audio Video Transport Protocol (AVTP) Layer 2 wire frame builder.
//!
//! Synthesizes IEEE 1722 Audio Video Transport Protocol (`avtp`) frames over Ethernet II
//! (`EtherType = 0x22F0`) addressed by default to the IEEE 1722 multicast address
//! `91:E0:F0:01:00:00`. Supports AVTP Audio Format (`aaf`, subtype `0x02` default), IEC 61883
//! (`iec61883`, `0x00`), Compressed Video Format (`cvf`, `0x03`), Non-Time-Synchronous Control
//! (`ntcf`, `0x82`), Time-Synchronous Control (`tscfa`, `0x05`), and MAAP (`maap`, `0xFE`),
//! encoding `sv = 1`, `version = 0`, `streamid`, `seqnum`, and `avtptime`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b avtp [aaf|iec61883|cvf|ntcf|tscfa|maap] [streamid <u64>] [seqnum <u8>] [avtptime <u32>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Default 4-byte PCM audio sample stub emitted when `avtp aaf` has no explicit payload.
pub(crate) const DEFAULT_AVTP_AAF_STUB: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

/// Default 8-byte IEC 61883 CIP AM824 header prepended to `avtp iec61883` stream payloads.
pub(crate) const DEFAULT_AVTP_CIP_HDR: [u8; 8] = [0x00, 0x01, 0x00, 0x00, 0x90, 0x00, 0xFF, 0xFF];

/// Default 4-byte AM824 audio stub emitted when `avtp iec61883` has no explicit payload.
pub(crate) const DEFAULT_AVTP_IEC_STUB: [u8; 4] = [0x40, 0x00, 0x00, 0x00];

/// Default 8-byte RFC 2435 JPEG main header prepended to `avtp cvf` video payloads.
pub(crate) const DEFAULT_AVTP_JPEG_HDR: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x01, 0x32, 0x50, 0x3C];

/// Default 4-byte JPEG SOI/EOI stub emitted when `avtp cvf` has no explicit payload.
pub(crate) const DEFAULT_AVTP_JPEG_STUB: [u8; 4] = [0xFF, 0xD8, 0xFF, 0xD9];

/// Builds an IEEE 1722 AVTP stream or control PDU payload (excluding Ethernet II header).
pub fn build_avtp_payload(spec: &AvtpSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let msg_norm = spec
        .msg_type
        .unwrap_or("aaf")
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], "");
    let stream_id = spec.stream_id.unwrap_or(1);
    let seq_num = spec.seq_num.unwrap_or(1);
    let avtp_time = spec.avtp_time.unwrap_or(0);

    match msg_norm.as_str() {
        "ntcf" => {
            let data_len = payload.len().min(0x07FF) as u16;
            let mut out = Vec::with_capacity(12 + payload.len());
            out.push(0x82); // NTSCF subtype
            out.push(0x80 | (((data_len >> 8) as u8) & 0x07)); // sv=1, ver=0, data_len[10..8]
            out.push((data_len & 0xFF) as u8);
            out.push(seq_num);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        "maap" => {
            let mut out = Vec::with_capacity(28 + payload.len());
            out.push(0xFE); // MAAP subtype
            out.push(0x03); // sv=0, ver=0, msg_type=MAAP_ANNOUNCE (3)
            out.push(0x08); // maap_version=1, data_len_hi=0
            out.push(16); // maap_data_length = 16
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(&[0x91, 0xE0, 0xF0, 0x00, 0x00, 0x00]); // requested_start_addr
            out.extend_from_slice(&1_u16.to_be_bytes()); // requested_count
            out.extend_from_slice(&[0u8; 8]); // conflict_start_addr + conflict_count
            out.extend_from_slice(payload);
            out
        }
        "iec61883" => {
            let body = if payload.is_empty() {
                DEFAULT_AVTP_IEC_STUB.as_slice()
            } else {
                payload
            };
            let stream_data_len =
                8usize.saturating_add(body.len()).min(usize::from(u16::MAX)) as u16;
            let mut out = Vec::with_capacity(32 + body.len());
            out.extend_from_slice(&[0x00, 0x81, seq_num, 0x00]);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(&avtp_time.to_be_bytes());
            out.extend_from_slice(&[0u8; 4]); // gateway_info
            out.extend_from_slice(&stream_data_len.to_be_bytes());
            out.extend_from_slice(&[0x40, 0xA0]); // tag=1 (CIP), channel=0, tcode=0xA, sy=0
            out.extend_from_slice(&DEFAULT_AVTP_CIP_HDR);
            out.extend_from_slice(body);
            out
        }
        "cvf" => {
            let body = if payload.is_empty() {
                DEFAULT_AVTP_JPEG_STUB.as_slice()
            } else {
                payload
            };
            let stream_data_len =
                8usize.saturating_add(body.len()).min(usize::from(u16::MAX)) as u16;
            let mut out = Vec::with_capacity(32 + body.len());
            out.extend_from_slice(&[0x03, 0x81, seq_num, 0x00]);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(&avtp_time.to_be_bytes());
            out.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]); // RFC payload type, MJPEG (0x00)
            out.extend_from_slice(&stream_data_len.to_be_bytes());
            out.extend_from_slice(&[0x00, 0x00]);
            out.extend_from_slice(&DEFAULT_AVTP_JPEG_HDR);
            out.extend_from_slice(body);
            out
        }
        "tscfa" => {
            let data_len = payload.len().min(usize::from(u16::MAX)) as u16;
            let mut out = Vec::with_capacity(24 + payload.len());
            out.extend_from_slice(&[0x05, 0x81, seq_num, 0x00]);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(&avtp_time.to_be_bytes());
            out.extend_from_slice(&[0u8; 4]);
            out.extend_from_slice(&data_len.to_be_bytes());
            out.extend_from_slice(&[0x00, 0x00]);
            out.extend_from_slice(payload);
            out
        }
        _ => {
            // Default: AVTP Audio Format (AAF, subtype 0x02, 32-bit PCM, 16 kHz, 2 ch, 16-bit)
            let body = if payload.is_empty() {
                DEFAULT_AVTP_AAF_STUB.as_slice()
            } else {
                payload
            };
            let stream_data_len = body.len().min(usize::from(u16::MAX)) as u16;
            let mut out = Vec::with_capacity(24 + body.len());
            out.extend_from_slice(&[0x02, 0x81, seq_num, 0x00]);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(&avtp_time.to_be_bytes());
            out.extend_from_slice(&[0x02, 0x20, 0x02, 0x10]);
            out.extend_from_slice(&stream_data_len.to_be_bytes());
            out.extend_from_slice(&[0x00, 0x00]);
            out.extend_from_slice(body);
            out
        }
    }
}

/// Builds a complete IEEE 802.3 Ethernet II AVTP frame (`EtherType = 0x22F0`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing encounters invalid context constraints.
pub fn build_avtp_frame(
    ctx: &WireContext,
    spec: &AvtpSpec<'_>,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_avtp_payload(spec, payload);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x91, 0xE0, 0xF0, 0x01, 0x00, 0x00]);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x22F0,
        &pdu,
    ))
}
