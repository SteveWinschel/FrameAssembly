//! PKIX Time-Stamp Protocol (PKIX-TSP) (`pkixtsp`) reverse decompiler.
//!
//! Standard: RFC 3161 (HTTP `application/timestamp-query` / `application/timestamp-reply`).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if, push_flag_if, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Decodes an unsigned integer from ASN.1 DER INTEGER value bytes.
fn decode_uint_der(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 9 {
        return None;
    }
    let slice = if bytes.len() == 9 && bytes.first() == Some(&0) {
        bytes.get(1..)?
    } else {
        bytes
    };
    let mut acc = 0u64;
    for &b in slice {
        acc = acc.checked_shl(8)?.checked_add(u64::from(b))?;
    }
    Some(acc)
}

/// Decodes ASN.1 DER OID value bytes into a dotted decimal string.
fn decode_oid_value(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    let mut arcs_read = 0usize;
    let mut out = String::new();
    while pos < bytes.len() && arcs_read < 32 {
        let mut val = 0u64;
        let mut done = false;
        for _ in 0..10 {
            let b = *bytes.get(pos)?;
            pos += 1;
            val = val.checked_shl(7)?.checked_add(u64::from(b & 0x7f))?;
            if (b & 0x80) == 0 {
                done = true;
                break;
            }
        }
        if !done {
            return None;
        }
        if arcs_read == 0 {
            let (a, b) = if val < 40 {
                (0, val)
            } else if val < 80 {
                (1, val - 40)
            } else {
                (2, val - 80)
            };
            let _ = write!(out, "{a}.{b}");
        } else {
            let _ = write!(out, ".{val}");
        }
        arcs_read += 1;
    }
    if pos == bytes.len() { Some(out) } else { None }
}

/// Maps a known digest OID byte slice to a `pkixtsp` `hashalg` keyword.
fn oid_to_hashalg(oid: &[u8]) -> Option<&'static str> {
    match oid {
        [0x2b, 0x0e, 0x03, 0x02, 0x1a] => Some("sha1"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => Some("sha256"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => Some("sha384"),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => Some("sha512"),
        _ => None,
    }
}

/// Attempts to dissect a `pkixtsp` HTTP+DER payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pkixtsp(payload: &[u8]) -> Option<ProtocolDissection> {
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let hdr_bytes = payload.get(..sep)?;
    let hdr_str = core::str::from_utf8(hdr_bytes).ok()?;
    let body_all = payload.get(sep.checked_add(4)?..)?;
    if body_all.first() != Some(&0x30) {
        return None;
    }

    let mut is_query = false;
    let mut is_reply = false;
    let mut host = "ts.example";
    let mut uri = "/ts";
    for (idx, line) in hdr_str.split("\r\n").enumerate() {
        if idx == 0 {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("POST")
                && let Some(path) = parts.next()
            {
                uri = path;
            }
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-type") {
                if val.eq_ignore_ascii_case("application/timestamp-query") {
                    is_query = true;
                } else if val.eq_ignore_ascii_case("application/timestamp-reply") {
                    is_reply = true;
                }
            } else if name.eq_ignore_ascii_case("host") {
                host = val;
            }
        }
    }
    if !is_query && !is_reply {
        return None;
    }

    let (top_tag, top_val, consumed) = read_der_tlv(body_all, 0)?;
    if top_tag != 0x30 {
        return None;
    }

    let mut tokens = String::from("pkixtsp");
    if is_reply {
        push_flag_if(&mut tokens, "isreply", true);
        let (st_tag, st_val, _) = read_der_tlv(top_val, 0)?;
        if st_tag != 0x30 {
            return None;
        }
        let (int_tag, int_val, mut pos) = read_der_tlv(st_val, 0)?;
        if int_tag != 0x02 {
            return None;
        }
        let status = u8::try_from(decode_uint_der(int_val)?).ok()?;
        push_if(&mut tokens, "pkistatus", status, 0);
        while pos < st_val.len() {
            let (tag, val, next) = read_der_tlv(st_val, pos)?;
            match tag {
                0x30 => {
                    if let Some((ft, fv, _)) = read_der_tlv(val, 0)
                        && ft == 0x0c
                        && let Ok(s) = core::str::from_utf8(fv)
                    {
                        push_str_if(&mut tokens, "statusstr", s, "");
                    }
                }
                0x03 if val.len() >= 5 => {
                    let fi = c_be_u32(val, 1)?;
                    push_hex(&mut tokens, "failinfo", u64::from(fi), 0, 8);
                }
                _ => {}
            }
            pos = next;
        }
    } else {
        push_str_if(&mut tokens, "hosthdr", host, "ts.example");
        push_str_if(&mut tokens, "uripath", uri, "/ts");
        let (vtag, vval, mi_off) = read_der_tlv(top_val, 0)?;
        if vtag != 0x02 {
            return None;
        }
        let ver = u8::try_from(decode_uint_der(vval)?).ok()?;
        push_if(&mut tokens, "tspver", ver, 1);

        let (mitag, mival, mut pos) = read_der_tlv(top_val, mi_off)?;
        if mitag != 0x30 {
            return None;
        }
        let (atag, aval, imp_off) = read_der_tlv(mival, 0)?;
        if atag != 0x30 {
            return None;
        }
        let (otag, oval, _) = read_der_tlv(aval, 0)?;
        if otag != 0x06 {
            return None;
        }
        let alg = oid_to_hashalg(oval)?;
        push_str_if(&mut tokens, "hashalg", alg, "sha256");

        let (itag, ival, _) = read_der_tlv(mival, imp_off)?;
        if itag != 0x04 {
            return None;
        }
        push_bytes_if(&mut tokens, "imprinthex", ival, &[0xaau8; 32]);

        while pos < top_val.len() {
            let (tag, val, next) = read_der_tlv(top_val, pos)?;
            match tag {
                0x06 => {
                    let oid = decode_oid_value(val)?;
                    push_str_if(&mut tokens, "reqpolicy", &oid, "");
                }
                0x02 => {
                    let nonce = decode_uint_der(val)?;
                    push_if(&mut tokens, "tspnonce", nonce, 0);
                }
                0x01 => {
                    push_flag_if(
                        &mut tokens,
                        "certreq",
                        val.first().copied().unwrap_or(0) != 0,
                    );
                }
                _ => {}
            }
            pos = next;
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Pkixtsp,
        tokens,
        residual_payload: body_all.get(consumed..)?.to_vec(),
        explicit_transport: None,
    })
}
