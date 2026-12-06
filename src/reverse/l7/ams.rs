//! Beckhoff TwinCAT ADS/AMS (`ams`, TCP `48898`) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for Beckhoff TwinCAT AMS/TCP frames
//! over TCP port `48898` and universal L4 transport carriers. It validates the 6-byte AMS/TCP
//! length prefix, 32-byte little-endian AMS header (`TargetNetId`, `TargetPort`, `SenderNetId`,
//! `SenderPort`, `CmdId`, `StateFlags`, `cbData`, `ErrorCode`, `InvokeId`), and command-specific
//! ADS request/response bodies while eliding default values for clean 1:1 roundtrip output.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::ams::{
    DEFAULT_DST_AMS_PORT, DEFAULT_INDEX_GROUP, DEFAULT_SRC_AMS_PORT, DEFAULT_SRC_NET_ID,
    DEFAULT_TARGET_NET_ID,
};
use crate::reverse::{ProtocolDissection, sd_tp};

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

/// Formats a 6-byte AmsNetId as a dotted decimal string (`a.b.c.d.e.f`).
fn format_net_id(id: &[u8]) -> Option<String> {
    if id.len() != 6 {
        return None;
    }
    Some(alloc::format!(
        "{}.{}.{}.{}.{}.{}",
        id[0],
        id[1],
        id[2],
        id[3],
        id[4],
        id[5]
    ))
}

/// Dissects a Beckhoff TwinCAT ADS/AMS TCP payload into canonical `.frasm` tokens.
pub(crate) fn dissect_ams(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Tcp {
        None
    } else if transport == TransportProto::Udp {
        Some(TransportProto::Udp)
    } else {
        return None;
    };

    if payload.len() < 38 || checked_le_u16(payload, 0)? != 0 {
        return None;
    }
    let ams_tcp_len = usize::try_from(checked_le_u32(payload, 2)?).ok()?;
    if 6usize.checked_add(ams_tcp_len)? != payload.len() {
        return None;
    }

    let hdr = payload.get(6..38)?;
    let target_net = hdr.get(0..6)?;
    let dst_ams_port = checked_le_u16(hdr, 6)?;
    let src_net = hdr.get(8..14)?;
    let src_ams_port = checked_le_u16(hdr, 14)?;
    let cmd_id = checked_le_u16(hdr, 16)?;
    let state_flags = checked_le_u16(hdr, 18)?;
    let cb_data = usize::try_from(checked_le_u32(hdr, 20)?).ok()?;
    let error_code = checked_le_u32(hdr, 24)?;
    let invoke_id = checked_le_u32(hdr, 28)?;

    if error_code != 0 || (state_flags & 0xFFFE) != 0x0004 {
        return None;
    }
    if 38usize.checked_add(cb_data)? != payload.len() {
        return None;
    }
    if src_port != 48898 && dst_port != 48898 && cb_data == 0 && !matches!(cmd_id, 1 | 4) {
        return None;
    }

    let is_response = (state_flags & 0x0001) != 0;
    let body = payload.get(38..)?;

    let mut index_group = DEFAULT_INDEX_GROUP;
    let mut index_offset = 0u32;
    let residual: Vec<u8>;

    let cmd_kw = match (cmd_id, is_response) {
        (1, false) => {
            residual = body.to_vec();
            Some("readdeviceinfo")
        }
        (1, true) => {
            if body.len() < 24 || checked_le_u32(body, 0)? != 0 {
                return None;
            }
            residual = body.get(24..)?.to_vec();
            Some("readdeviceinfo")
        }
        (2, false) => {
            if body.len() < 12 || checked_le_u32(body, 8)? != 4 {
                return None;
            }
            index_group = checked_le_u32(body, 0)?;
            index_offset = checked_le_u32(body, 4)?;
            residual = body.get(12..)?.to_vec();
            None
        }
        (2, true) | (9, true) => {
            if body.len() < 8 || checked_le_u32(body, 0)? != 0 {
                return None;
            }
            let dlen = usize::try_from(checked_le_u32(body, 4)?).ok()?;
            if 8usize.checked_add(dlen)? != body.len() {
                return None;
            }
            let data = body.get(8..)?;
            residual = if data == [0u8; 4] {
                Vec::new()
            } else {
                data.to_vec()
            };
            if cmd_id == 9 {
                Some("readwrite")
            } else {
                None
            }
        }
        (3, false) => {
            if body.len() < 12 {
                return None;
            }
            index_group = checked_le_u32(body, 0)?;
            index_offset = checked_le_u32(body, 4)?;
            let dlen = usize::try_from(checked_le_u32(body, 8)?).ok()?;
            if 12usize.checked_add(dlen)? != body.len() {
                return None;
            }
            let data = body.get(12..)?;
            residual = if data == [0u8; 4] {
                Vec::new()
            } else {
                data.to_vec()
            };
            Some("write")
        }
        (3, true) => {
            if body.len() < 4 || checked_le_u32(body, 0)? != 0 {
                return None;
            }
            residual = body.get(4..)?.to_vec();
            Some("write")
        }
        (4, false) => {
            residual = body.to_vec();
            Some("readstate")
        }
        (4, true) => {
            if body.len() < 8 || checked_le_u32(body, 0)? != 0 {
                return None;
            }
            residual = body.get(8..)?.to_vec();
            Some("readstate")
        }
        (5, false) => {
            if body.len() < 8 {
                return None;
            }
            let dlen = usize::try_from(checked_le_u32(body, 4)?).ok()?;
            if 8usize.checked_add(dlen)? != body.len() {
                return None;
            }
            residual = body.get(8..)?.to_vec();
            Some("writectrl")
        }
        (5, true) => {
            if body.len() < 4 || checked_le_u32(body, 0)? != 0 {
                return None;
            }
            residual = body.get(4..)?.to_vec();
            Some("writectrl")
        }
        (9, false) => {
            if body.len() < 16 || checked_le_u32(body, 8)? != 4 {
                return None;
            }
            index_group = checked_le_u32(body, 0)?;
            index_offset = checked_le_u32(body, 4)?;
            let wlen = usize::try_from(checked_le_u32(body, 12)?).ok()?;
            if 16usize.checked_add(wlen)? != body.len() {
                return None;
            }
            let data = body.get(16..)?;
            residual = if data == [0u8; 4] {
                Vec::new()
            } else {
                data.to_vec()
            };
            Some("readwrite")
        }
        _ => return None,
    };

    let mut tokens = String::from("ams");
    if let Some(kw) = cmd_kw {
        tokens.push(' ');
        tokens.push_str(kw);
    }
    if is_response {
        tokens.push_str(" response");
    }
    if target_net != DEFAULT_TARGET_NET_ID {
        let formatted = format_net_id(target_net)?;
        let _ = write!(tokens, " targetnetid \"{formatted}\"");
    }
    if src_net != DEFAULT_SRC_NET_ID {
        let formatted = format_net_id(src_net)?;
        let _ = write!(tokens, " srcnetid \"{formatted}\"");
    }
    if dst_ams_port != DEFAULT_DST_AMS_PORT {
        let _ = write!(tokens, " dstamsport {dst_ams_port}");
    }
    if src_ams_port != DEFAULT_SRC_AMS_PORT {
        let _ = write!(tokens, " srcamsport {src_ams_port}");
    }
    if index_group != DEFAULT_INDEX_GROUP {
        let _ = write!(tokens, " indexgroup 0x{index_group:x}");
    }
    if index_offset != 0 {
        let _ = write!(tokens, " indexoffset {index_offset}");
    }
    if invoke_id != 1 {
        let _ = write!(tokens, " invokeid {invoke_id}");
    }

    Some(sd_tp(Protocol::Ams, tokens, residual, explicit_transport))
}
