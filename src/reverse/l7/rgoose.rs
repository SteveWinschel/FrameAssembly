//! IEC 61850-90-5 Routable GOOSE / Sampled Values (`rgoose`) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for IEC 61850-90-5 R-GOOSE and R-SV
//! frames carried over UDP port `102` and universal L4 transport carriers. It validates the RFC
//! 1240 CLTP header, 23-byte session header (`0xA1` R-GOOSE or `0xA2` R-SV), payload framing, and
//! inner ASN.1 BER `goosePdu` or `savPdu` tags while eliding defaults for 1:1 roundtrip output.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::rgoose::{
    DEFAULT_DAT_SET, DEFAULT_GO_ID, DEFAULT_GOCB_REF, DEFAULT_SPDU_ID, DEFAULT_SQ_NUM,
    DEFAULT_ST_NUM, DEFAULT_SV_ID,
};
use crate::reverse::{ProtocolDissection, sd_tp};

/// Parses a single ASN.1 BER TLV `(tag, value, rest)` safely without panicking on truncated frames.
fn parse_ber_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let len_byte = *buf.get(1)?;
    let (val_len, hdr_len) = if len_byte <= 0x7F {
        (usize::from(len_byte), 2usize)
    } else if len_byte == 0x81 {
        (usize::from(*buf.get(2)?), 3usize)
    } else if len_byte == 0x82 {
        (usize::from(super::checked_be_u16(buf, 2)?), 4usize)
    } else {
        return None;
    };
    let end = hdr_len.checked_add(val_len)?;
    let val = buf.get(hdr_len..end)?;
    let rest = buf.get(end..)?;
    Some((tag, val, rest))
}

/// Decodes a 1-to-4-byte big-endian unsigned integer inside a BER TLV value slice.
fn parse_ber_u32(val: &[u8]) -> Option<u32> {
    if val.is_empty() || val.len() > 4 {
        return None;
    }
    let mut acc = 0u32;
    for &b in val {
        acc = (acc << 8) | u32::from(b);
    }
    Some(acc)
}

/// Dissects an IEC 61850-90-5 R-GOOSE or R-SV UDP payload into canonical `.frasm` tokens.
pub(crate) fn dissect_rgoose(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Udp {
        None
    } else {
        return None;
    };

    if src_port != 102 && dst_port != 102 && !transport.is_universal_carrier() {
        return None;
    }

    if payload.len() < 37 || payload[0] != 0x01 || payload[1] != 0x40 {
        return None;
    }
    let is_sv = match payload[2] {
        0xA1 => false,
        0xA2 => true,
        _ => return None,
    };
    if payload[3] != 0x17 || payload[4] != 0x80 || payload[5] != 0x15 {
        return None;
    }

    let spdu_num = super::checked_be_u32(payload, 10)?;
    let payload_len = usize::from(u16::try_from(super::checked_be_u32(payload, 27)?).ok()?);
    let item_end = 31usize.checked_add(payload_len)?;
    let item = payload.get(31..item_end)?;
    if item.len() < 8 {
        return None;
    }
    let expected_pdu_tag = if is_sv { 0x82 } else { 0x81 };
    if item[0] != expected_pdu_tag {
        return None;
    }
    let apdu_field_len = usize::from(super::checked_be_u16(item, 4)?);
    if apdu_field_len < 2 {
        return None;
    }
    let apdu = item.get(6..4usize.checked_add(apdu_field_len)?)?;

    let mut tokens = String::from("rgoose");
    let mut residual = Vec::new();
    if is_sv {
        tokens.push_str(" sv");
    }
    if spdu_num != DEFAULT_SPDU_ID {
        let _ = write!(tokens, " spduid {}", spdu_num);
    }

    if is_sv {
        let (pdu_tag, sav_body, _) = parse_ber_tlv(apdu)?;
        if pdu_tag != 0x60 {
            return None;
        }
        let mut cursor = sav_body;
        let mut asdu_bytes = None;
        while !cursor.is_empty() {
            let (tag, val, rest) = parse_ber_tlv(cursor)?;
            if tag == 0xA2 {
                asdu_bytes = Some(val);
            }
            cursor = rest;
        }
        let (seq_tag, asdu_body, _) = parse_ber_tlv(asdu_bytes?)?;
        if seq_tag != 0x30 {
            return None;
        }
        let mut ac = asdu_body;
        while !ac.is_empty() {
            let (tag, val, rest) = parse_ber_tlv(ac)?;
            match tag {
                0x80 => {
                    if let Ok(s) = core::str::from_utf8(val)
                        && s != DEFAULT_SV_ID
                    {
                        super::push_str_mod(&mut tokens, "goid", s);
                    }
                }
                0x81 => {
                    if let Ok(s) = core::str::from_utf8(val) {
                        super::push_str_mod(&mut tokens, "datset", s);
                    }
                }
                0x82 => {
                    if let Some(v) = parse_ber_u32(val)
                        && v != DEFAULT_SQ_NUM
                    {
                        let _ = write!(tokens, " sqnum {}", v);
                    }
                }
                0x83 => {
                    if let Some(v) = parse_ber_u32(val)
                        && v != DEFAULT_ST_NUM
                    {
                        let _ = write!(tokens, " stnum {}", v);
                    }
                }
                0x87 if val != [0u8; 64].as_slice() => {
                    residual = val.to_vec();
                }
                _ => {}
            }
            ac = rest;
        }
    } else {
        let (pdu_tag, goose_body, _) = parse_ber_tlv(apdu)?;
        if pdu_tag != 0x61 {
            return None;
        }
        let mut cursor = goose_body;
        while !cursor.is_empty() {
            let (tag, val, rest) = parse_ber_tlv(cursor)?;
            match tag {
                0x80 => {
                    if let Ok(s) = core::str::from_utf8(val)
                        && s != DEFAULT_GOCB_REF
                    {
                        super::push_str_mod(&mut tokens, "gocbref", s);
                    }
                }
                0x82 => {
                    if let Ok(s) = core::str::from_utf8(val)
                        && s != DEFAULT_DAT_SET
                    {
                        super::push_str_mod(&mut tokens, "datset", s);
                    }
                }
                0x83 => {
                    if let Ok(s) = core::str::from_utf8(val)
                        && s != DEFAULT_GO_ID
                    {
                        super::push_str_mod(&mut tokens, "goid", s);
                    }
                }
                0x85 => {
                    if let Some(v) = parse_ber_u32(val)
                        && v != DEFAULT_ST_NUM
                    {
                        let _ = write!(tokens, " stnum {}", v);
                    }
                }
                0x86 => {
                    if let Some(v) = parse_ber_u32(val)
                        && v != DEFAULT_SQ_NUM
                    {
                        let _ = write!(tokens, " sqnum {}", v);
                    }
                }
                0xAB => {
                    if let Some((entry_tag, entry_val, _)) = parse_ber_tlv(val)
                        && entry_tag == 0x89
                    {
                        residual = entry_val.to_vec();
                    }
                }
                _ => {}
            }
            cursor = rest;
        }
    }

    Some(sd_tp(
        Protocol::Rgoose,
        tokens,
        residual,
        explicit_transport,
    ))
}
