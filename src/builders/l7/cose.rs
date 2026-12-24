//! RFC 9052 COSE (`cose`) over HTTP `application/cose` wire payload builder.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::CoseSpec;
use crate::builders::WireContext;

/// Default payload bytes (`"test"`).
pub(crate) const DEFAULT_PAYLOAD: &[u8] = b"test";
/// Default signature/tag bytes.
pub(crate) const DEFAULT_SIG: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

/// Appends a CBOR byte string header + data.
fn push_cbor_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() < 24 {
        out.push(0x40 | (bytes.len() as u8));
    } else {
        out.push(0x58);
        out.push(bytes.len().min(255) as u8);
    }
    out.extend_from_slice(&bytes[..bytes.len().min(255)]);
}

/// Builds a `cose` object wrapped in HTTP POST `application/cose`.
pub fn build_cose_payload(
    _ctx: &WireContext<'_>,
    spec: &CoseSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or("sign1");
    let alg = spec.alg.unwrap_or(7);
    let data = spec.payloadbytes.as_deref().unwrap_or(DEFAULT_PAYLOAD);
    let sig = spec.sig.as_deref().unwrap_or(DEFAULT_SIG);
    let mut cose = Vec::with_capacity(16 + data.len() + sig.len());
    let (cose_type_param, tag_bytes): (&str, &[u8]) = match msgtype {
        "encrypt0" => ("cose-encrypt0", &[0xD0]),
        "mac0" => ("cose-mac0", &[0xD1]),
        "sign" => ("cose-sign", &[0xD8, 0x62]),
        "encrypt" => ("cose-encrypt", &[0xD8, 0x60]),
        "mac" => ("cose-mac", &[0xD8, 0x61]),
        _ => ("cose-sign1", &[0xD2]),
    };
    cose.extend_from_slice(tag_bytes);
    cose.push(0x84);
    let alg_b = if alg == 0 {
        0x20u8
    } else if alg <= 24 {
        0x20 | (alg - 1)
    } else {
        0x26
    };
    push_cbor_bstr(&mut cose, &[0xA1, 0x01, alg_b]);
    cose.push(0xA0); // unprotected map
    push_cbor_bstr(&mut cose, data);
    push_cbor_bstr(&mut cose, sig);

    let mut head = String::new();
    let _ = write!(
        head,
        "POST /cose HTTP/1.1\r\nHost: cose.example\r\nContent-Type: application/cose; cose-type=\"{cose_type_param}\"\r\nContent-Length: {}\r\n\r\n",
        cose.len()
    );
    let mut out = Vec::with_capacity(head.len() + cose.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&cose);
    out.extend_from_slice(payload_bytes);
    out
}
