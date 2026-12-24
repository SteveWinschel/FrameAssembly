//! SNMP Multiplex Protocol (SMUX) (`smux`) reverse decompiler.
//!
//! Standard: RFC 1227 (SNMP MUX Protocol and MIB, IANA TCP 199).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bool_if, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Decodes a minimal two's-complement ASN.1 BER INTEGER value slice into `i32`.
fn decode_ber_i32(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let sign = if (*bytes.first()? & 0x80) != 0 {
        -1i32
    } else {
        0i32
    };
    let mut acc = sign;
    for &b in bytes {
        acc = (acc << 8) | i32::from(b);
    }
    Some(acc)
}

/// Decodes an ASN.1 BER OBJECT IDENTIFIER value slice into dotted-decimal ASCII.
fn decode_ber_oid(bytes: &[u8]) -> Option<String> {
    let first = *bytes.first()?;
    let (a, b) = if first >= 80 {
        (2u32, u32::from(first - 80))
    } else {
        (u32::from(first / 40), u32::from(first % 40))
    };
    let mut out = String::with_capacity(24);
    let _ = write!(out, "{a}.{b}");
    let mut pos = 1usize;
    while pos < bytes.len() {
        let mut val = 0u32;
        let mut count = 0usize;
        loop {
            let byte = *bytes.get(pos)?;
            pos += 1;
            count += 1;
            if count > 5 {
                return None;
            }
            val = val.checked_shl(7)?.checked_add(u32::from(byte & 0x7F))?;
            if (byte & 0x80) == 0 {
                break;
            }
        }
        let _ = write!(out, ".{val}");
    }
    Some(out)
}

/// Attempts to dissect a `smux` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_smux(payload: &[u8]) -> Option<ProtocolDissection> {
    let (tag, val, end) = read_der_tlv(payload, 0)?;
    let mut tokens = String::from("smux");

    match tag {
        0x41 => {
            let reason = u8::try_from(decode_ber_i32(val)?).ok()?;
            push_if(&mut tokens, "reason", reason, 0);
        }
        0x60 => {
            let (t0, v0, p1) = read_der_tlv(val, 0)?;
            let (t1, v1, p2) = read_der_tlv(val, p1)?;
            let (t2, v2, p3) = read_der_tlv(val, p2)?;
            let (t3, v3, _) = read_der_tlv(val, p3)?;
            if t0 != 0x02 || t1 != 0x06 || t2 != 0x04 || t3 != 0x04 {
                return None;
            }
            let smuxver = u8::try_from(decode_ber_i32(v0)?).ok()?;
            let identity = decode_ber_oid(v1)?;
            let descr = core::str::from_utf8(v2).ok()?;
            let passwd = core::str::from_utf8(v3).ok()?;
            push_str_if(&mut tokens, "pdu", "open", "close");
            push_if(&mut tokens, "smuxver", smuxver, 0);
            push_str_if(&mut tokens, "identity", &identity, "1.3.6.1.4.1");
            push_str_if(&mut tokens, "descr", descr, "");
            push_str_if(&mut tokens, "passwd", passwd, "");
        }
        0x62 => {
            let (t0, v0, p1) = read_der_tlv(val, 0)?;
            let (t1, v1, p2) = read_der_tlv(val, p1)?;
            let (t2, v2, _) = read_der_tlv(val, p2)?;
            if t0 != 0x06 || t1 != 0x02 || t2 != 0x02 {
                return None;
            }
            let subtree = decode_ber_oid(v0)?;
            let priority = decode_ber_i32(v1)?;
            let operation = u8::try_from(decode_ber_i32(v2)?).ok()?;
            push_str_if(&mut tokens, "pdu", "rreq", "close");
            push_str_if(&mut tokens, "subtree", &subtree, "1.3.6.1.2.1");
            push_if(&mut tokens, "priority", priority, -1);
            push_if(&mut tokens, "operation", operation, 2);
        }
        0x43 => {
            let priority = decode_ber_i32(val)?;
            push_str_if(&mut tokens, "pdu", "rrsp", "close");
            push_if(&mut tokens, "priority", priority, -1);
        }
        0x44 => {
            let commit = decode_ber_i32(val)? != 0;
            push_str_if(&mut tokens, "pdu", "sout", "close");
            push_bool_if(&mut tokens, "commit", commit, true);
        }
        0xA0..=0xA4 => {
            let pdu = match tag {
                0xA0 => "get",
                0xA1 => "getnext",
                0xA2 => "response",
                0xA3 => "set",
                _ => "trap",
            };
            let (t0, v0, _) = read_der_tlv(val, 0)?;
            if t0 != 0x02 {
                return None;
            }
            let reqid = decode_ber_i32(v0)?;
            push_str_if(&mut tokens, "pdu", pdu, "close");
            push_if(&mut tokens, "reqid", reqid, 1);
        }
        _ => return None,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Smux,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
