//! OMG Data Distribution Service Real-Time Publish-Subscribe (`rtps`, UDP `7400`) Layer 7 decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG reverse dissector for OMG DDSI-RTPS v2.3
//! frames over UDP port `7400` and universal L4 transport carriers. It validates the 20-byte `RTPS`
//! header (`RTPS` magic, version `2.3`, 12-byte `guidPrefix`) and single-submessage length bounds
//! for `DATA` (`0x15`), `HEARTBEAT` (`0x07`), `ACKNACK` (`0x06`), `GAP` (`0x08`), `INFO_TS`
//! (`0x09`), and `INFO_DST` (`0x0E`), extracting non-default `guidprefix`, `readerid`, `writerid`,
//! `seqnum`, and CDR payload bytes for exact 1:1 roundtrip decompilation.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::rtps::{DEFAULT_GUID_PREFIX, DEFAULT_READER_ID, DEFAULT_WRITER_ID};
use crate::reverse::{ProtocolDissection, be_u32, bytes_to_hex_lower, sd_tp};

/// Reads a checked little-endian `u16` at `offset` within `buf`.
fn checked_le_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let b = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// Reads a checked little-endian `u32` at `offset` within `buf`.
fn checked_le_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let b = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Decodes an 8-byte little-endian RTPS `SequenceNumber_t` (`high: i32`, `low: u32`) at `offset`.
fn checked_rtps_seqnum_le(buf: &[u8], offset: usize) -> Option<u64> {
    let high = checked_le_u32(buf, offset)?;
    let low = checked_le_u32(buf, offset.checked_add(4)?)?;
    Some((u64::from(high) << 32) | u64::from(low))
}

/// Dissects an OMG DDSI-RTPS v2.3 UDP or universal-carrier payload into canonical `.frasm` tokens.
pub(crate) fn dissect_rtps(
    transport: TransportProto,
    _src_port: u16,
    _dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Udp {
        None
    } else {
        return None;
    };

    if payload.len() < 24 || payload.get(..4)? != b"RTPS" || *payload.get(4)? != 2 {
        return None;
    }
    let guid_prefix = payload.get(8..20)?;
    let sm_id = *payload.get(20)?;
    let flags = *payload.get(21)?;
    if (flags & 0x01) == 0 {
        return None;
    }
    let octets_to_next = usize::from(checked_le_u16(payload, 22)?);
    let sm_end = 24usize.checked_add(octets_to_next)?;
    if sm_end != payload.len() {
        return None;
    }
    let sm_body = payload.get(24..sm_end)?;

    let mut mode_kw: Option<&str> = None;
    let mut reader_id = DEFAULT_READER_ID;
    let mut writer_id = DEFAULT_WRITER_ID;
    let mut seq_num = 1u64;
    let mut residual = Vec::new();

    match sm_id {
        0x15 => {
            if sm_body.len() < 24 {
                return None;
            }
            reader_id = be_u32(sm_body, 4);
            writer_id = be_u32(sm_body, 8);
            seq_num = checked_rtps_seqnum_le(sm_body, 12)?;
            if sm_body.get(20..24) == Some(&[0x00, 0x01, 0x00, 0x00][..]) {
                let data = sm_body.get(24..)?;
                if data != [0u8; 4] {
                    residual = data.to_vec();
                }
            } else {
                residual = sm_body.get(20..)?.to_vec();
            }
        }
        0x07 => {
            if sm_body.len() != 28 {
                return None;
            }
            mode_kw = Some("heartbeat");
            reader_id = be_u32(sm_body, 0);
            writer_id = be_u32(sm_body, 4);
            seq_num = checked_rtps_seqnum_le(sm_body, 16)?;
        }
        0x06 => {
            if sm_body.len() != 24 {
                return None;
            }
            mode_kw = Some("acknack");
            reader_id = be_u32(sm_body, 0);
            writer_id = be_u32(sm_body, 4);
            seq_num = checked_rtps_seqnum_le(sm_body, 8)?;
        }
        0x08 => {
            if sm_body.len() != 28 {
                return None;
            }
            mode_kw = Some("gap");
            reader_id = be_u32(sm_body, 0);
            writer_id = be_u32(sm_body, 4);
            seq_num = checked_rtps_seqnum_le(sm_body, 8)?;
        }
        0x09 => {
            if sm_body.len() != 8 {
                return None;
            }
            mode_kw = Some("infots");
        }
        0x0E => {
            if sm_body.len() != 12 {
                return None;
            }
            mode_kw = Some("infodst");
        }
        _ => return None,
    }

    let mut tokens = String::from("rtps");
    if let Some(kw) = mode_kw {
        tokens.push(' ');
        tokens.push_str(kw);
    }
    if guid_prefix != DEFAULT_GUID_PREFIX {
        let _ = write!(
            tokens,
            " guidprefix \"{}\"",
            bytes_to_hex_lower(guid_prefix)
        );
    }
    if reader_id != DEFAULT_READER_ID {
        let _ = write!(tokens, " readerid 0x{reader_id:08x}");
    }
    if writer_id != DEFAULT_WRITER_ID {
        let _ = write!(tokens, " writerid 0x{writer_id:08x}");
    }
    if seq_num != 1 {
        let _ = write!(tokens, " seqnum {seq_num}");
    }

    Some(sd_tp(Protocol::Rtps, tokens, residual, explicit_transport))
}
