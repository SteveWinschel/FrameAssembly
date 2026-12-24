//! SGs Application Part (`sgsap`) wire payload builder.
//!
//! Standard: 3GPP TS 29.118.

use crate::ast::SgsapSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Encodes an ASCII digit string into 3GPP TBCD octets.
fn encode_tbcd(digits: &str) -> Vec<u8> {
    let bytes = digits.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().div_ceil(2));
    let mut i = 0usize;
    while i < bytes.len() {
        let d0 = bytes[i].wrapping_sub(b'0') & 0x0F;
        let d1 = if i + 1 < bytes.len() {
            bytes[i + 1].wrapping_sub(b'0') & 0x0F
        } else {
            0x0F
        };
        out.push((d1 << 4) | d0);
        i += 2;
    }
    out
}

/// Encodes a dotted FQDN into DNS label wire format.
fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        if !label.is_empty() && label.len() <= 63 {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

/// Builds a `sgsap` wire payload from `spec` and `payload_bytes`.
pub fn build_sgsap_payload(
    _ctx: &WireContext<'_>,
    spec: &SgsapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = 0x1Du8;
    if spec.pagingreq {
        msgtype = 0x01;
    }
    if spec.pagingrej {
        msgtype = 0x02;
    }
    if spec.servreq {
        msgtype = 0x06;
    }
    if spec.dlunitdata {
        msgtype = 0x07;
    }
    if spec.ulunitdata {
        msgtype = 0x08;
    }
    if spec.luareq {
        msgtype = 0x09;
    }
    if spec.resetind {
        msgtype = 0x15;
    }
    if spec.resetack {
        msgtype = 0x16;
    }
    if spec.status {
        msgtype = 0x1D;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }

    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.push(msgtype);
    if msgtype == 0x1D || spec.cause.is_some() {
        body.extend_from_slice(&[0x08, 0x01, spec.cause.unwrap_or(1)]);
    }
    if let Some(imsi) = spec.imsi {
        let tbcd = encode_tbcd(imsi);
        if tbcd.len() <= 255 {
            body.push(0x01);
            body.push(tbcd.len() as u8);
            body.extend_from_slice(&tbcd);
        }
    }
    if let Some(mme) = spec.mmename {
        let enc = encode_dns_name(mme);
        if enc.len() <= 255 {
            body.push(0x09);
            body.push(enc.len() as u8);
            body.extend_from_slice(&enc);
        }
    }
    if let Some(vlr) = spec.vlrname {
        let enc = encode_dns_name(vlr);
        if enc.len() <= 255 {
            body.push(0x0A);
            body.push(enc.len() as u8);
            body.extend_from_slice(&enc);
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
