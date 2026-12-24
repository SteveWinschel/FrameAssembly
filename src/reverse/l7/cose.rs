//! RFC 9052 COSE (`cose`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::l7::split_crlf_headers;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads a CBOR byte string header + slice.
fn read_cbor_bstr(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let b0 = *buf.first()?;
    let (len, hdr) = if (0x40..0x58).contains(&b0) {
        (usize::from(b0 - 0x40), 1usize)
    } else if b0 == 0x58 {
        (usize::from(*buf.get(1)?), 2usize)
    } else {
        return None;
    };
    let end = hdr.checked_add(len)?;
    Some((buf.get(hdr..end)?, buf.get(end..)?))
}

/// Dissects HTTP POST messages carrying `Content-Type: application/cose`.
pub(crate) fn dissect_cose(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    if !hdrs.contains("Content-Type: application/cose") {
        return None;
    }
    let (msgtype, after_tag) = match body.first()? {
        0xD0 => ("encrypt0", body.get(1..)?),
        0xD1 => ("mac0", body.get(1..)?),
        0xD2 => ("sign1", body.get(1..)?),
        0xD8 => match body.get(1)? {
            0x60 => ("encrypt", body.get(2..)?),
            0x61 => ("mac", body.get(2..)?),
            0x62 => ("sign", body.get(2..)?),
            _ => return None,
        },
        _ => return None,
    };
    let rest = after_tag.strip_prefix(&[0x84])?;
    let (prot, r1) = read_cbor_bstr(rest)?;
    if prot.len() != 3 || prot[0] != 0xA1 || prot[1] != 0x01 {
        return None;
    }
    let alg = if prot[2] == 0x20 {
        0u8
    } else {
        (prot[2] & 0x1F) + 1
    };
    let r2 = r1.strip_prefix(&[0xA0])?;
    let (data, r3) = read_cbor_bstr(r2)?;
    let (sig, residual) = read_cbor_bstr(r3)?;

    let mut t = String::from("cose");
    push_str_if(&mut t, "msgtype", msgtype, "sign1");
    push_if(&mut t, "alg", alg, 7);
    push_bytes_if(
        &mut t,
        "payloadbytes",
        data,
        crate::builders::l7::cose::DEFAULT_PAYLOAD,
    );
    push_bytes_if(&mut t, "sig", sig, crate::builders::l7::cose::DEFAULT_SIG);
    Some(sd(Protocol::Cose, t, residual.to_vec()))
}
