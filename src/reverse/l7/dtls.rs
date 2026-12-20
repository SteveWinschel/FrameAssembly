//! Datagram Transport Layer Security (`dtls`, RFC 6347 / RFC 9147) Layer 7 decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 6347 and RFC 9147 DTLS 1.2
//! (`0xFEFD`) records and unfragmented handshake messages (`clienthello`, `helloverifyrequest`,
//! `serverhello`, `certificate`, `finished`, `alert`, `appdata`). It validates the 13-byte DTLS
//! record header and 12-byte DTLS handshake header using checked bounds arithmetic, decodes
//! `epoch`, 48-bit `seqnum`, hexadecimal `cookie` bytes, `sni` (`0x0000`), `alpn` (`0x0010`),
//! and `ciphersuite` attributes, and supports universal TCP, UDP, and SCTP transport carriers.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, sd_tp};

use super::{checked_be_u16, push_str_mod};

/// Checks whether `payload` starts with a bounded DTLS record header (`0xFEFD` or `0xFEFF`).
pub(crate) fn is_dtls_signature(payload: &[u8]) -> bool {
    let Some(ct) = payload.first().copied() else {
        return false;
    };
    if !matches!(ct, 20..=25) {
        return false;
    }
    if !matches!(checked_be_u16(payload, 1), Some(0xFEFD | 0xFEFF)) {
        return false;
    }
    let Some(rlen) = checked_be_u16(payload, 11) else {
        return false;
    };
    13usize.checked_add(usize::from(rlen)) == Some(payload.len())
}

/// Reads a big-endian 24-bit unsigned integer at `offset` within `buf`.
fn checked_be_u24(buf: &[u8], offset: usize) -> Option<usize> {
    let b = buf.get(offset..offset + 3)?;
    Some(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
}

/// Formats `bytes` as lowercase hexadecimal without separators.
fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parses optional TLS/DTLS extensions (`0x0000` SNI, `0x0010` ALPN, `0xFFFF` payload).
fn parse_dtls_extensions(
    hs_body: &[u8],
    mut pos: usize,
    allow_sni: bool,
) -> Option<(Option<&str>, Option<&str>, Vec<u8>)> {
    if pos == hs_body.len() {
        return Some((None, None, Vec::new()));
    }
    let exts_len = checked_be_u16(hs_body, pos)? as usize;
    pos += 2;
    let exts_end = pos.checked_add(exts_len)?;
    if exts_end != hs_body.len() {
        return None;
    }
    let mut sni_opt: Option<&str> = None;
    let mut alpn_opt: Option<&str> = None;
    let mut ext_payload = Vec::new();
    while pos < exts_end {
        let ext_type = checked_be_u16(hs_body, pos)?;
        let ext_len = checked_be_u16(hs_body, pos + 2)? as usize;
        pos += 4;
        let ext_end = pos.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        let ext_data = hs_body.get(pos..ext_end)?;
        if allow_sni
            && ext_type == 0x0000
            && sni_opt.is_none()
            && let Some(nlen) = checked_be_u16(ext_data, 3)
            && 5usize.checked_add(usize::from(nlen)) == Some(ext_data.len())
            && let Ok(s) = core::str::from_utf8(&ext_data[5..])
        {
            sni_opt = Some(s);
        } else if ext_type == 0x0010
            && alpn_opt.is_none()
            && let Some(&plen) = ext_data.get(2)
            && 3usize.checked_add(usize::from(plen)) == Some(ext_data.len())
            && let Ok(s) = core::str::from_utf8(&ext_data[3..])
        {
            alpn_opt = Some(s);
        } else if ext_type == 0xFFFF && ext_end == exts_end && !ext_data.is_empty() {
            ext_payload = ext_data.to_vec();
        } else {
            return None;
        }
        pos = ext_end;
    }
    Some((sni_opt, alpn_opt, ext_payload))
}

/// Appends non-default `epoch` and 48-bit `seqnum` modifiers onto `tokens`.
fn push_epoch_seq(tokens: &mut String, epoch: u16, seq_num: u64, default_epoch: u16) {
    if epoch != default_epoch {
        let _ = write!(tokens, " epoch {epoch}");
    }
    if seq_num != 0 {
        let _ = write!(tokens, " seqnum {seq_num}");
    }
}

/// Dissects an RFC 6347 / RFC 9147 DTLS 1.2 (`0xFEFD`) record and optional handshake message.
pub(crate) fn dissect_dtls(
    transport: TransportProto,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !is_dtls_signature(payload) {
        return None;
    }
    let content_type = *payload.first()?;
    if checked_be_u16(payload, 1)? != 0xFEFD {
        return None;
    }
    let epoch = checked_be_u16(payload, 3)?;
    let seq_slice = payload.get(5..11)?;
    let seq_num = ((u64::from(seq_slice[0])) << 40)
        | ((u64::from(seq_slice[1])) << 32)
        | ((u64::from(seq_slice[2])) << 24)
        | ((u64::from(seq_slice[3])) << 16)
        | ((u64::from(seq_slice[4])) << 8)
        | u64::from(seq_slice[5]);
    let body = payload.get(13..)?;

    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Udp {
        None
    } else {
        return None;
    };

    if matches!(content_type, 21 | 23) {
        let (mode, default_epoch, is_default_body) = if content_type == 21 {
            ("alert", 0u16, body == [0x02, 0x28])
        } else {
            (
                "appdata",
                1u16,
                body == [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
            )
        };
        let mut tokens = String::from("dtls ");
        tokens.push_str(mode);
        push_epoch_seq(&mut tokens, epoch, seq_num, default_epoch);
        let residual = if is_default_body {
            Vec::new()
        } else {
            body.to_vec()
        };
        return Some(sd_tp(Protocol::Dtls, tokens, residual, explicit_transport));
    }

    if content_type != 22 || body.len() < 12 {
        return None;
    }
    let hs_type = body[0];
    let hs_len = checked_be_u24(body, 1)?;
    let msg_seq = checked_be_u16(body, 4)?;
    let frag_off = checked_be_u24(body, 6)?;
    let frag_len = checked_be_u24(body, 9)?;
    if msg_seq != 0
        || frag_off != 0
        || frag_len != hs_len
        || 12usize.checked_add(hs_len)? != body.len()
    {
        return None;
    }
    let hs_body = body.get(12..)?;

    let mut tokens = String::from("dtls");
    let mut residual = Vec::new();
    match hs_type {
        11 => {
            tokens.push_str(" certificate");
            push_epoch_seq(&mut tokens, epoch, seq_num, 0);
            if hs_body != [0x00, 0x00, 0x00] {
                residual = hs_body.to_vec();
            }
        }
        20 => {
            tokens.push_str(" finished");
            push_epoch_seq(&mut tokens, epoch, seq_num, 1);
            if hs_body != [0x33; 12] {
                residual = hs_body.to_vec();
            }
        }
        3 => {
            if checked_be_u16(hs_body, 0)? != 0xFEFD {
                return None;
            }
            let clen = usize::from(*hs_body.get(2)?);
            if 3usize.checked_add(clen)? != hs_body.len() {
                return None;
            }
            let cookie = hs_body.get(3..)?;
            tokens.push_str(" helloverifyrequest");
            push_epoch_seq(&mut tokens, epoch, seq_num, 0);
            if cookie != [0xde, 0xad, 0xbe, 0xef] {
                let _ = write!(tokens, " cookie \"{}\"", encode_hex_lower(cookie));
            }
        }
        2 => {
            if hs_body.len() < 38
                || checked_be_u16(hs_body, 0)? != 0xFEFD
                || hs_body.get(2..34)? != [0x22u8; 32]
                || *hs_body.get(34)? != 0
                || *hs_body.get(37)? != 0
            {
                return None;
            }
            let cs = checked_be_u16(hs_body, 35)?;
            let (_sni, alpn_opt, ext_payload) = parse_dtls_extensions(hs_body, 38, false)?;
            tokens.push_str(" serverhello");
            push_epoch_seq(&mut tokens, epoch, seq_num, 0);
            if cs != 0xc02f {
                let _ = write!(tokens, " ciphersuite 0x{cs:04x}");
            }
            if let Some(alpn) = alpn_opt {
                push_str_mod(&mut tokens, "alpn", alpn);
            }
            residual = ext_payload;
        }
        1 => {
            if hs_body.len() < 36
                || checked_be_u16(hs_body, 0)? != 0xFEFD
                || hs_body.get(2..34)? != [0x11u8; 32]
                || *hs_body.get(34)? != 0
            {
                return None;
            }
            let clen = usize::from(*hs_body.get(35)?);
            let cookie_end = 36usize.checked_add(clen)?;
            let cookie = hs_body.get(36..cookie_end)?;
            let cs_list_len = usize::from(checked_be_u16(hs_body, cookie_end)?);
            if cs_list_len != 2 {
                return None;
            }
            let cs = checked_be_u16(hs_body, cookie_end + 2)?;
            if hs_body.get(cookie_end + 4..cookie_end + 6)? != [0x01, 0x00] {
                return None;
            }
            let (sni_opt, alpn_opt, ext_payload) =
                parse_dtls_extensions(hs_body, cookie_end + 6, true)?;
            tokens.push_str(" clienthello");
            push_epoch_seq(&mut tokens, epoch, seq_num, 0);
            if !cookie.is_empty() {
                let _ = write!(tokens, " cookie \"{}\"", encode_hex_lower(cookie));
            }
            if let Some(sni) = sni_opt {
                push_str_mod(&mut tokens, "sni", sni);
            }
            if cs != 0xc02f {
                let _ = write!(tokens, " ciphersuite 0x{cs:04x}");
            }
            if let Some(alpn) = alpn_opt {
                push_str_mod(&mut tokens, "alpn", alpn);
            }
            residual = ext_payload;
        }
        _ => return None,
    }

    Some(sd_tp(Protocol::Dtls, tokens, residual, explicit_transport))
}
