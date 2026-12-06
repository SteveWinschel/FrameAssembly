//! Plan 9 File Protocol (9P2000 / 9P2000.L) Layer 7 wire payload builder.
//!
//! This module serializes [`P9Spec`] into little-endian 9P frames transported over TCP port
//! `564`. Every message includes the 7-byte header (`size[4 LE]`, `type[1]`, `tag[2 LE]`), with
//! zero-argument `p9` emitting `Tversion` (`type = 100`, `tag = 0xFFFF`, `msize = 8192`,
//! `version = "9P2000.L"`), alongside `Rversion`, `Tattach`, `Rattach`, `Twalk`, `Rwalk`, and
//! 9P2000.L `Treaddir`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Appends a 9P length-prefixed string (`len[2 LE]` + UTF-8 bytes).
fn push_p9_str(out: &mut Vec<u8>, raw: &str) {
    let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let bytes = decoded.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&bytes[..len]);
}

/// Builds a little-endian 9P2000 / 9P2000.L message payload from `spec` and `payload_bytes`.
pub fn build_p9_payload(_ctx: &WireContext, spec: &P9Spec<'_>, payload_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);

    let (msg_type, default_tag) = if spec.is_rversion {
        let msize = spec.msize.unwrap_or(8192);
        let ver = spec.version.unwrap_or("9P2000.L");
        body.extend_from_slice(&msize.to_le_bytes());
        push_p9_str(&mut body, ver);
        (101u8, 0xFFFFu16)
    } else if spec.is_rattach {
        body.push(0x80);
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&1u64.to_le_bytes());
        (105u8, 1u16)
    } else if spec.is_twalk {
        let fid = spec.fid.unwrap_or(1);
        let new_fid = fid.saturating_add(1);
        body.extend_from_slice(&fid.to_le_bytes());
        body.extend_from_slice(&new_fid.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        (110u8, 1u16)
    } else if spec.is_rwalk {
        body.extend_from_slice(&0u16.to_le_bytes());
        (111u8, 1u16)
    } else if spec.is_treaddir {
        let fid = spec.fid.unwrap_or(1);
        let count = spec.msize.unwrap_or(4096);
        body.extend_from_slice(&fid.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&count.to_le_bytes());
        (40u8, 1u16)
    } else if spec.is_tattach
        || (!spec.is_tversion
            && spec.version.is_none()
            && (spec.uname.is_some() || spec.fid.is_some()))
    {
        let fid = spec.fid.unwrap_or(1);
        let uname = spec.uname.unwrap_or("root");
        body.extend_from_slice(&fid.to_le_bytes());
        body.extend_from_slice(&u32::MAX.to_le_bytes());
        push_p9_str(&mut body, uname);
        push_p9_str(&mut body, "");
        (104u8, 1u16)
    } else {
        let _ = spec.is_tversion;
        let msize = spec.msize.unwrap_or(8192);
        let ver = spec.version.unwrap_or("9P2000.L");
        body.extend_from_slice(&msize.to_le_bytes());
        push_p9_str(&mut body, ver);
        (100u8, 0xFFFFu16)
    };

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }

    let tag = spec.tag.unwrap_or(default_tag);
    let total_len = 7u32.saturating_add(body.len() as u32);
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&total_len.to_le_bytes());
    out.push(msg_type);
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&body);
    out
}
