//! RFC 9458 Oblivious HTTP (`ohttp`) wire payload builder.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OhttpSpec;
use crate::builders::WireContext;

/// Default 32-byte encapsulated KEM shared secret.
pub(crate) const DEFAULT_ENC: [u8; 32] = [0x55; 32];

/// Builds an `ohttp` payload wrapped in HTTP POST with the RFC 9458 media type.
pub fn build_ohttp_payload(
    _ctx: &WireContext<'_>,
    spec: &OhttpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let media = if spec.keyconfig.unwrap_or(false) {
        "application/ohttp-keys"
    } else if spec.response.unwrap_or(false) {
        "message/ohttp-res"
    } else {
        "message/ohttp-req"
    };
    let keyid = spec.keyid.unwrap_or(1);
    let kem = spec.kem.unwrap_or(0x0020);
    let kdf = spec.kdf.unwrap_or(0x0001);
    let aead = spec.aead.unwrap_or(0x0001);
    let enc = spec.enc.as_deref().unwrap_or(&DEFAULT_ENC);
    let mut body = Vec::with_capacity(7 + enc.len() + 24);
    body.push(keyid);
    body.extend_from_slice(&kem.to_be_bytes());
    body.extend_from_slice(&kdf.to_be_bytes());
    body.extend_from_slice(&aead.to_be_bytes());
    body.extend_from_slice(enc);
    body.extend_from_slice(&[0xAA; 24]);
    let mut head = String::new();
    let _ = write!(
        head,
        "POST /ohttp HTTP/1.1\r\nHost: relay.example\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
