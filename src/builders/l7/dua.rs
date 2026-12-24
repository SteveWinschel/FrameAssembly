//! DPNSS/DASS2-User Adaptation Layer (`dua`) wire payload builder.
//!
//! Standard: RFC 4129.

use crate::ast::DuaSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Appends a 4-byte-aligned 32-bit integer SIGTRAN TLV.
fn push_tlv_u32(out: &mut Vec<u8>, tag: u16, value: u32) {
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(&value.to_be_bytes());
}

/// Appends a 4-byte-padded 16-bit parameter TLV (2-byte value + 2-byte spare).
fn push_tlv_u16_pad(out: &mut Vec<u8>, tag: u16, value: u16) {
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(&value.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00]);
}

/// Appends a 4-byte-padded UTF-8 string SIGTRAN TLV.
fn push_tlv_bytes(out: &mut Vec<u8>, tag: u16, data: &[u8]) {
    let tlen = 4usize.saturating_add(data.len()).min(usize::from(u16::MAX));
    let copy_len = tlen - 4;
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(tlen as u16).to_be_bytes());
    out.extend_from_slice(&data[..copy_len]);
    let pad = (4 - (copy_len % 4)) % 4;
    out.resize(out.len() + pad, 0);
}

/// Builds a `dua` wire payload from `spec` and `payload_bytes`.
pub fn build_dua_payload(
    _ctx: &WireContext<'_>,
    spec: &DuaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let spare = spec.spare.unwrap_or(0);
    let mut msgclass = 3u8;
    let mut msgtype = 1u8;
    if spec.aspup {
        msgclass = 3;
        msgtype = 1;
    }
    if spec.aspdown {
        msgclass = 3;
        msgtype = 2;
    }
    if spec.beat {
        msgclass = 3;
        msgtype = 3;
    }
    if spec.aspupack {
        msgclass = 3;
        msgtype = 4;
    }
    if spec.aspdownack {
        msgclass = 3;
        msgtype = 5;
    }
    if spec.beatack {
        msgclass = 3;
        msgtype = 6;
    }
    if spec.aspactive {
        msgclass = 4;
        msgtype = 1;
    }
    if spec.aspactiveack {
        msgclass = 4;
        msgtype = 3;
    }
    if let Some(c) = spec.msgclass {
        msgclass = c;
    }
    if let Some(t) = spec.msgtype {
        msgtype = t;
    }

    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.extend_from_slice(&[version, spare, msgclass, msgtype, 0, 0, 0, 0]);
    if let Some(v) = spec.iid {
        push_tlv_u32(&mut body, 0x0001, v);
    }
    if let Some(v) = spec.dlci {
        push_tlv_u16_pad(&mut body, 0x0005, v);
    }
    if let Some(v) = spec.aspid {
        push_tlv_u32(&mut body, 0x0011, v);
    }
    if let Some(s) = spec.infostr {
        push_tlv_bytes(&mut body, 0x0004, s.as_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len() as u32;
    body[4..8].copy_from_slice(&total.to_be_bytes());
    body
}
