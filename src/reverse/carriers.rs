//! Shared fuzz-safe binary decoding, carrier envelope (PPPoE/ONC-RPC/DCE-RPC/ZEP/TPKT/GSMTAP),
//! stored-gunzip, and bounded TLV helpers for protocol reverse dissectors.
//!
//! Every helper returns `Option` cleanly with zero panics or unchecked slicing on untrusted bytes.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Reads a big-endian `u16` at `off`, returning `None` if out of bounds.
#[must_use]
pub(crate) fn c_be_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

/// Reads a little-endian `u16` at `off`, returning `None` if out of bounds.
#[must_use]
pub(crate) fn c_le_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

/// Reads a big-endian `u32` at `off`, returning `None` if out of bounds.
#[must_use]
pub(crate) fn c_be_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Reads a little-endian `u32` at `off`, returning `None` if out of bounds.
#[must_use]
pub(crate) fn c_le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Reads a big-endian `u64` at `off`, returning `None` if out of bounds.
#[must_use]
pub(crate) fn c_be_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Reads a little-endian `u64` at `off`, returning `None` if out of bounds.
#[must_use]
pub(crate) fn c_le_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Appends ` <kw>` when `flag` is `true`.
pub(crate) fn push_flag_if(out: &mut String, kw: &str, flag: bool) {
    if flag {
        out.push(' ');
        out.push_str(kw);
    }
}

/// Appends ` <kw> "<hex>"` when `bytes` is non-empty and differs from `default`.
pub(crate) fn push_bytes_if(out: &mut String, kw: &str, bytes: &[u8], default: &[u8]) {
    if !bytes.is_empty() && bytes != default {
        out.push(' ');
        out.push_str(kw);
        out.push_str(" \"");
        out.push_str(&crate::reverse::bytes_to_hex_lower(bytes));
        out.push('"');
    }
}

/// Appends ` <kw> 1` or ` <kw> 0` when `val != default`.
pub(crate) fn push_bool_if(out: &mut String, kw: &str, val: bool, default: bool) {
    if val != default {
        let _ = write!(out, " {kw} {}", u8::from(val));
    }
}

/// Bounded RFC 1952 stored-block gzip decoder (supports method 0 uncompressed blocks only).
#[must_use]
pub(crate) fn gunzip_store_rfc1952(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 18 || data.get(..3) != Some(&[0x1F, 0x8B, 0x08]) {
        return None;
    }
    let flags = *data.get(3)?;
    let mut pos = 10usize;
    if (flags & 0x04) != 0 {
        let xlen = usize::from(c_le_u16(data, pos)?);
        pos = pos.checked_add(2 + xlen)?;
    }
    for bit in [0x08u8, 0x10u8] {
        if (flags & bit) != 0 {
            let end = data.get(pos..)?.iter().position(|&b| b == 0)?;
            pos = pos.checked_add(end + 1)?;
        }
    }
    if (flags & 0x02) != 0 {
        pos = pos.checked_add(2)?;
    }
    let body_end = data.len().checked_sub(8)?;
    let mut out = Vec::new();
    let mut blocks = 0usize;
    while pos < body_end {
        if blocks >= 256 || out.len() > 262_144 {
            return None;
        }
        let header = *data.get(pos)?;
        pos += 1;
        if (header >> 1) & 0x03 != 0 {
            return None;
        }
        let len = usize::from(c_le_u16(data, pos)?);
        let nlen = usize::from(c_le_u16(data, pos + 2)?);
        if len ^ nlen != 0xFFFF {
            return None;
        }
        pos = pos.checked_add(4)?;
        let chunk = data.get(pos..pos.checked_add(len)?)?;
        if pos + len > body_end {
            return None;
        }
        out.extend_from_slice(chunk);
        pos += len;
        blocks += 1;
        if (header & 1) != 0 {
            break;
        }
    }
    let expected_crc = c_le_u32(data, body_end)?;
    if crate::builders::carriers::crc32_ieee(&out) != expected_crc {
        return None;
    }
    Some(out)
}

/// Decodes one bounded ASN.1 BER/DER TLV header, returning `(tag, value_slice, next_offset)`.
#[must_use]
pub(crate) fn read_der_tlv(data: &[u8], off: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(off)?;
    let l0 = *data.get(off + 1)?;
    let (len, hdr_len) = if l0 < 0x80 {
        (usize::from(l0), 2usize)
    } else if l0 == 0x80 || l0 == 0xFF {
        return None;
    } else {
        let count = usize::from(l0 & 0x7F);
        if count > core::mem::size_of::<usize>() {
            return None;
        }
        let lb = data.get(off + 2..off.checked_add(2 + count)?)?;
        let mut acc = 0usize;
        for &byte in lb {
            acc = acc.checked_shl(8)?.checked_add(usize::from(byte))?;
        }
        (acc, 2 + count)
    };
    let start = off.checked_add(hdr_len)?;
    let end = start.checked_add(len)?;
    Some((tag, data.get(start..end)?, end))
}

/// Decodes a PPPoE Session (`0x8864`) envelope, returning `(session_id, ppp_proto, body)`.
#[must_use]
pub(crate) fn parse_pppoe_session_body(data: &[u8]) -> Option<(u16, u16, &[u8])> {
    if data.len() < 8 || *data.first()? != 0x11 || *data.get(1)? != 0x00 {
        return None;
    }
    let session_id = c_be_u16(data, 2)?;
    let len = usize::from(c_be_u16(data, 4)?);
    if len < 2 {
        return None;
    }
    let end = 6usize.checked_add(len)?;
    let ppp_proto = c_be_u16(data, 6)?;
    let body = data.get(8..end.min(data.len()))?;
    Some((session_id, ppp_proto, body))
}

/// Decodes an ONC-RPC v2 Call header (RFC 5531), returning `(xid, prog, vers, proc_num, body)`.
#[must_use]
pub(crate) fn parse_onc_rpc_v2_call(
    data: &[u8],
    tcp_rm: bool,
) -> Option<(u32, u32, u32, u32, &[u8])> {
    let s = if tcp_rm {
        if data.len() < 44 {
            return None;
        }
        data.get(4..)?
    } else {
        if data.len() < 40 {
            return None;
        }
        data
    };
    let xid = c_be_u32(s, 0)?;
    let msg_type = c_be_u32(s, 4)?;
    let rpc_vers = c_be_u32(s, 8)?;
    if msg_type != 0 || rpc_vers != 2 {
        return None;
    }
    let prog = c_be_u32(s, 12)?;
    let vers = c_be_u32(s, 16)?;
    let proc_num = c_be_u32(s, 20)?;
    let cred_len = usize::try_from(c_be_u32(s, 28)?).ok()?;
    let cred_pad = (cred_len + 3) & !3;
    let verf_off = 32usize.checked_add(cred_pad)?;
    let verf_len = usize::try_from(c_be_u32(s, verf_off.checked_add(4)?)?).ok()?;
    let verf_pad = (verf_len + 3) & !3;
    let body_off = verf_off.checked_add(8)?.checked_add(verf_pad)?;
    Some((xid, prog, vers, proc_num, s.get(body_off..)?))
}

/// Parsed DCE/RPC Connectionless v4 header fields: `(ptype, if_uuid, if_ver, opnum, seqnum, body)`.
pub(crate) type DcerpcClHeader<'a> = (u8, [u8; 16], u32, u16, u32, &'a [u8]);

/// Decodes an 80-byte DCE/RPC Connectionless v4 header, returning `(ptype, if_uuid, if_ver, opnum, seqnum, body)`.
#[must_use]
pub(crate) fn parse_dcerpc_cl_v4(data: &[u8]) -> Option<DcerpcClHeader<'_>> {
    if data.len() < 80 || *data.first()? != 0x04 {
        return None;
    }
    let ptype = *data.get(1)?;
    let uuid_slice = data.get(24..40)?;
    let mut if_uuid = [0u8; 16];
    if_uuid.copy_from_slice(uuid_slice);
    let if_ver = c_le_u32(data, 60)?;
    let seqnum = c_le_u32(data, 64)?;
    let opnum = c_le_u16(data, 68)?;
    let blen = usize::from(c_le_u16(data, 74)?);
    let end = 80usize.checked_add(blen)?;
    let body = data.get(80..end.min(data.len()))?;
    Some((ptype, if_uuid, if_ver, opnum, seqnum, body))
}

/// Decodes a ZEP v2 Data header (`UDP 17754`), returning `(channel, device_id, seqno, psdu)`.
#[must_use]
pub(crate) fn parse_zep_v2_data(data: &[u8]) -> Option<(u8, u16, u32, &[u8])> {
    if data.len() < 32 || data.get(..4) != Some(b"EX\x02\x01") {
        return None;
    }
    let channel = *data.get(4)?;
    let device_id = c_be_u16(data, 5)?;
    let seqno = c_be_u32(data, 17)?;
    let plen = usize::from(*data.get(31)?);
    let psdu = data.get(32..32usize.checked_add(plen)?)?;
    Some((channel, device_id, seqno, psdu))
}

/// Decodes an RFC 1006 TPKT v3 + COTP DT envelope, returning the inner OSI body slice.
#[must_use]
pub(crate) fn parse_tpkt_cotp_dt(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 7 || data.get(..2) != Some(&[3, 0]) {
        return None;
    }
    let total = usize::from(c_be_u16(data, 2)?);
    if total < 7 || total > data.len() {
        return None;
    }
    let li = usize::from(*data.get(4)?);
    let pdu_type = *data.get(5)?;
    if pdu_type != 0xF0 || 5usize.checked_add(li)? > total {
        return None;
    }
    data.get(5 + li..total)
}

/// Decodes a GSMTAP v2 header (`UDP 4729`), returning `(gsm_type, sub_type, arfcn, body)`.
#[must_use]
pub(crate) fn parse_gsmtap_v2(data: &[u8]) -> Option<(u8, u8, u16, &[u8])> {
    if data.len() < 16 || *data.first()? != 0x02 {
        return None;
    }
    let hdr_len = usize::from(*data.get(1)?) * 4;
    if hdr_len < 16 || hdr_len > data.len() {
        return None;
    }
    let gsm_type = *data.get(2)?;
    let arfcn = c_be_u16(data, 4)?;
    let sub_type = *data.get(12)?;
    Some((gsm_type, sub_type, arfcn, data.get(hdr_len..)?))
}
