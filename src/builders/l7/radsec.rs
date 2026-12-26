//! RADIUS over TLS (RadSec) (`radsec`) Layer 7 wire payload builder.
//!
//! Standard: RFC 6614 (<https://datatracker.ietf.org/doc/html/rfc6614>).

use alloc::vec::Vec;

use crate::ast::RadsecSpec;
use crate::builders::WireContext;

/// Default trailing TLS 1.3 extensions (`supported_versions`, `signature_algorithms`, `supported_groups`, `key_share`).
const DEFAULT_TAIL_EXTS: &[u8] = &[
    0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03, 0x00, 0x0D, 0x00, 0x06, 0x00, 0x04, 0x04,
    0x03, 0x08, 0x04, 0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D, 0x00, 0x33, 0x00, 0x26, 0x00,
    0x24, 0x00, 0x1D, 0x00, 0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B,
    0x1C, 0x1D, 0x1E, 0x1F, 0x20,
];

/// Builds a `radsec` wire payload from `spec` and `payload_bytes`.
pub fn build_radsec_payload(
    _ctx: &WireContext<'_>,
    spec: &RadsecSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let rec_ver = spec.recordversion.unwrap_or(0x0301);
    let hs_ver = spec.handshakeversion.unwrap_or(0x0303);
    let cs = spec.ciphersuite.unwrap_or(0x1301);
    let sni = spec.sni.unwrap_or("aaa.example.test").as_bytes();
    let alpn = spec.alpn.unwrap_or("radius/tls").as_bytes();

    let mut exts = Vec::with_capacity(sni.len() + alpn.len() + 16 + DEFAULT_TAIL_EXTS.len());
    // SNI extension (0x0000)
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((sni.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni);
    // ALPN extension (0x0010)
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&((alpn.len() + 3) as u16).to_be_bytes());
    exts.extend_from_slice(&((alpn.len() + 1) as u16).to_be_bytes());
    exts.push(alpn.len().min(255) as u8);
    exts.extend_from_slice(&alpn[..alpn.len().min(255)]);
    exts.extend_from_slice(DEFAULT_TAIL_EXTS);

    let mut ch = Vec::with_capacity(44 + exts.len());
    ch.extend_from_slice(&hs_ver.to_be_bytes());
    for i in 0..32u8 {
        ch.push(i);
    }
    ch.push(0x00); // session_id length
    ch.extend_from_slice(&0x0004u16.to_be_bytes());
    ch.extend_from_slice(&cs.to_be_bytes());
    ch.extend_from_slice(&0x1302u16.to_be_bytes());
    ch.extend_from_slice(&[0x01, 0x00]); // compression methods
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let hs_len = ch.len();
    let rec_len = 4 + hs_len;
    let mut out = Vec::with_capacity(5 + rec_len + payload_bytes.len());
    out.push(0x16);
    out.extend_from_slice(&rec_ver.to_be_bytes());
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01);
    out.push(((hs_len >> 16) & 0xFF) as u8);
    out.push(((hs_len >> 8) & 0xFF) as u8);
    out.push((hs_len & 0xFF) as u8);
    out.extend_from_slice(&ch);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
