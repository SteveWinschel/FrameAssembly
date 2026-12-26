//! DNS over TLS (DoT) (`dot`) Layer 7 wire payload builder.
//!
//! Standard: RFC 7858 (<https://datatracker.ietf.org/doc/html/rfc7858>).

use alloc::vec::Vec;

use crate::ast::DotSpec;
use crate::builders::WireContext;

/// Default TLS SNI hostname.
pub(crate) const DEFAULT_SNI: &str = "dns.example.test";

/// Default TLS ALPN protocol string (`"dot"`).
pub(crate) const DEFAULT_ALPN: &str = "dot";

/// Default 32-byte ClientHello random value.
pub(crate) const DEFAULT_RANDOM: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];

/// Fixed trailing TLS 1.3 extensions (`supported_versions`, `sig_algs`, `supported_groups`, `key_share`).
const TRAILING_EXTS: &[u8] = &[
    0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03, 0x00, 0x0D, 0x00, 0x06, 0x00, 0x04, 0x04,
    0x03, 0x08, 0x04, 0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D, 0x00, 0x33, 0x00, 0x26, 0x00,
    0x24, 0x00, 0x1D, 0x00, 0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B,
    0x1C, 0x1D, 0x1E, 0x1F, 0x20,
];

/// Appends a 1-byte length-prefixed UTF-8 string (capped at 255 bytes) to `out`.
fn push_lstr(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(255);
    out.push(u8::try_from(len).unwrap_or(255));
    if let Some(sl) = bytes.get(..len) {
        out.extend_from_slice(sl);
    }
}

/// Builds a `dot` wire payload from `spec` and `payload_bytes`.
pub fn build_dot_payload(
    _ctx: &WireContext<'_>,
    spec: &DotSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let sni = spec.sni.unwrap_or(DEFAULT_SNI).as_bytes();
    let sni_len = sni.len().min(255);
    let alpn = spec.alpn.unwrap_or(DEFAULT_ALPN).as_bytes();
    let alpn_len = alpn.len().min(255);

    let mut exts = Vec::with_capacity(sni_len + alpn_len + TRAILING_EXTS.len() + 20);
    // SNI extension (0x0000).
    let sni_list_len = u16::try_from(sni_len + 3).unwrap_or(u16::MAX);
    let sni_ext_len = u16::try_from(sni_len + 5).unwrap_or(u16::MAX);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&u16::try_from(sni_len).unwrap_or(u16::MAX).to_be_bytes());
    if let Some(s) = sni.get(..sni_len) {
        exts.extend_from_slice(s);
    }
    // ALPN extension (0x0010).
    let alpn_list_len = u16::try_from(alpn_len + 1).unwrap_or(u16::MAX);
    let alpn_ext_len = u16::try_from(alpn_len + 3).unwrap_or(u16::MAX);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&alpn_ext_len.to_be_bytes());
    exts.extend_from_slice(&alpn_list_len.to_be_bytes());
    exts.push(u8::try_from(alpn_len).unwrap_or(255));
    if let Some(a) = alpn.get(..alpn_len) {
        exts.extend_from_slice(a);
    }
    exts.extend_from_slice(TRAILING_EXTS);

    let hs_body_len = 2 + 32 + 1 + 6 + 2 + 2 + exts.len();
    let rec_len = 4 + hs_body_len;
    let hs_u32 = u32::try_from(hs_body_len).unwrap_or(0).to_be_bytes();

    let mut out = Vec::with_capacity(5 + rec_len + 32 + payload_bytes.len());
    out.push(0x16);
    out.extend_from_slice(&spec.recordversion.unwrap_or(0x0301).to_be_bytes());
    out.extend_from_slice(&u16::try_from(rec_len).unwrap_or(u16::MAX).to_be_bytes());
    out.push(0x01); // ClientHello.
    out.extend_from_slice(&hs_u32[1..4]);
    out.extend_from_slice(&spec.handshakeversion.unwrap_or(0x0303).to_be_bytes());
    out.extend_from_slice(DEFAULT_RANDOM);
    out.push(0x00); // Session ID length = 0.
    out.extend_from_slice(&0x0004u16.to_be_bytes());
    out.extend_from_slice(&spec.ciphersuite.unwrap_or(0x1301).to_be_bytes());
    out.extend_from_slice(&0x1302u16.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // Null compression.
    out.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&exts);

    if spec.qname.is_some() || spec.qtype.is_some() {
        out.extend_from_slice(b"DOTQ");
        push_lstr(&mut out, spec.qname.unwrap_or(""));
        push_lstr(&mut out, spec.qtype.unwrap_or("A"));
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
