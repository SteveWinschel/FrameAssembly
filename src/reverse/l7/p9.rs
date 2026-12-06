//! Plan 9 File Protocol (9P2000 / 9P2000.L) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `p9` packets on TCP port `564`.
//! It validates little-endian 9P message lengths and header tags across `Tversion`, `Rversion`,
//! `Tattach`, `Rattach`, `Twalk`, `Rwalk`, and 9P2000.L `Treaddir`, extracts `tag`, `fid`,
//! `msize`, `version`, and `uname` modifiers, and forwards trailing custom octets in
//! `residual_payload`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::{checked_le_u32, push_str_if};

/// Reads a checked little-endian `u16` at `offset` from `buf`.
fn checked_le_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let b = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// Reads a checked little-endian `u64` at `offset` from `buf`.
fn checked_le_u64(buf: &[u8], offset: usize) -> Option<u64> {
    let b = buf.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Reads a 9P 16-bit LE length-prefixed UTF-8 string from `buf`.
fn read_p9_str(buf: &[u8]) -> Option<(&str, &[u8])> {
    let len = checked_le_u16(buf, 0)? as usize;
    let end = 2usize.checked_add(len)?;
    let s = core::str::from_utf8(buf.get(2..end)?).ok()?;
    Some((s, buf.get(end..)?))
}

/// Dissects a little-endian 9P2000 / 9P2000.L PDU over TCP or universal carriers on port `564`.
pub(crate) fn dissect_p9(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Tcp || transport.is_universal_carrier())
        || !(src_port == 564 || dst_port == 564)
        || payload.len() < 7
    {
        return None;
    }

    let size = checked_le_u32(payload, 0)? as usize;
    if size != payload.len() {
        return None;
    }
    let mtype = payload[4];
    let tag = checked_le_u16(payload, 5)?;
    let body = payload.get(7..)?;

    let mut tokens = String::from("p9");
    let mut residual = Vec::new();
    let default_tag: u16;

    match mtype {
        100 => {
            default_tag = 0xFFFF;
            let msize = checked_le_u32(body, 0)?;
            let (ver, rem) = read_p9_str(body.get(4..)?)?;
            push_if(&mut tokens, "msize", msize, 8192);
            push_str_if(&mut tokens, "version", ver, "9P2000.L");
            residual.extend_from_slice(rem);
        }
        101 => {
            default_tag = 0xFFFF;
            tokens.push_str(" rversion");
            let msize = checked_le_u32(body, 0)?;
            let (ver, rem) = read_p9_str(body.get(4..)?)?;
            push_if(&mut tokens, "msize", msize, 8192);
            push_str_if(&mut tokens, "version", ver, "9P2000.L");
            residual.extend_from_slice(rem);
        }
        104 => {
            default_tag = 1;
            tokens.push_str(" tattach");
            let fid = checked_le_u32(body, 0)?;
            let afid = checked_le_u32(body, 4)?;
            if afid != u32::MAX {
                return None;
            }
            let (uname, rem1) = read_p9_str(body.get(8..)?)?;
            let (aname, rem2) = read_p9_str(rem1)?;
            if !aname.is_empty() {
                return None;
            }
            push_if(&mut tokens, "fid", fid, 1);
            push_str_if(&mut tokens, "uname", uname, "root");
            residual.extend_from_slice(rem2);
        }
        105 => {
            default_tag = 1;
            if body.len() < 13
                || body[0] != 0x80
                || checked_le_u32(body, 1)? != 0
                || checked_le_u64(body, 5)? != 1
            {
                return None;
            }
            tokens.push_str(" rattach");
            residual.extend_from_slice(body.get(13..)?);
        }
        110 => {
            default_tag = 1;
            let fid = checked_le_u32(body, 0)?;
            let new_fid = checked_le_u32(body, 4)?;
            let nwname = checked_le_u16(body, 8)?;
            if new_fid != fid.saturating_add(1) || nwname != 0 {
                return None;
            }
            tokens.push_str(" twalk");
            push_if(&mut tokens, "fid", fid, 1);
            residual.extend_from_slice(body.get(10..)?);
        }
        111 => {
            default_tag = 1;
            if checked_le_u16(body, 0)? != 0 {
                return None;
            }
            tokens.push_str(" rwalk");
            residual.extend_from_slice(body.get(2..)?);
        }
        40 => {
            default_tag = 1;
            let fid = checked_le_u32(body, 0)?;
            let offset = checked_le_u64(body, 4)?;
            let count = checked_le_u32(body, 12)?;
            if offset != 0 {
                return None;
            }
            tokens.push_str(" treaddir");
            push_if(&mut tokens, "fid", fid, 1);
            push_if(&mut tokens, "msize", count, 4096);
            residual.extend_from_slice(body.get(16..)?);
        }
        _ => return None,
    }

    push_if(&mut tokens, "tag", tag, default_tag);

    Some(ProtocolDissection {
        protocol: Protocol::P9,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
