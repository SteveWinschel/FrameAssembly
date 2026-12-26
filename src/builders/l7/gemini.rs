//! Gemini Protocol (TLS 1.3 ALPN) (`gemini`) Layer 7 wire payload builder.
//!
//! Standard: Project Gemini Specification (<https://geminiprotocol.net/docs/specification.gmi>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::GeminiSpec;
use crate::builders::WireContext;

/// Fixed TLS 1.3 ClientHello extension tail (supported_versions, sig_algs, groups, key_share).
pub(crate) const TLS_EXT_TAIL: &[u8] = &[
    0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03, 0x00, 0x0D, 0x00, 0x06, 0x00, 0x04, 0x04,
    0x03, 0x08, 0x04, 0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D, 0x00, 0x33, 0x00, 0x26, 0x00,
    0x24, 0x00, 0x1D, 0x00, 0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B,
    0x1C, 0x1D, 0x1E, 0x1F, 0x20,
];

/// Fixed 32-byte ClientRandom used in default Gemini ClientHello frames.
pub(crate) const CLIENT_RANDOM: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];

/// Builds a `gemini` TLS 1.3 ClientHello (or cleartext status/meta response) payload.
pub fn build_gemini_payload(
    _ctx: &WireContext<'_>,
    spec: &GeminiSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if spec.status.is_some() || spec.meta.is_some() {
        let status = spec.status.unwrap_or(20);
        let meta = match spec.meta {
            Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
            None => String::from("text/gemini"),
        };
        let mut line = String::new();
        let _ = write!(line, "{status:02} {meta}\r\n");
        let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
        out.extend_from_slice(line.as_bytes());
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }

    let rec_ver = spec.recordversion.unwrap_or(0x0301);
    let hs_ver = spec.handshakeversion.unwrap_or(0x0303);
    let cs = spec.ciphersuite.unwrap_or(0x1301);
    let sni = match spec.sni {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::from("gem.example.test"),
    };
    let alpn = match spec.alpn {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::from("gemini"),
    };
    let sni_bytes = sni.as_bytes();
    let alpn_bytes = alpn.as_bytes();

    let sni_ext_len = 5usize.saturating_add(sni_bytes.len());
    let alpn_ext_len = 3usize.saturating_add(alpn_bytes.len());
    let exts_len = 4usize
        .saturating_add(sni_ext_len)
        .saturating_add(4)
        .saturating_add(alpn_ext_len)
        .saturating_add(TLS_EXT_TAIL.len());
    let hs_len = 45usize.saturating_add(exts_len);
    let rec_len = 4usize.saturating_add(hs_len);

    let mut out = Vec::with_capacity(5 + rec_len + payload_bytes.len());
    out.push(0x16);
    out.extend_from_slice(&rec_ver.to_be_bytes());
    out.extend_from_slice(&u16::try_from(rec_len).unwrap_or(u16::MAX).to_be_bytes());
    out.push(0x01);
    let hs_be = u32::try_from(hs_len).unwrap_or(0x00FF_FFFF).to_be_bytes();
    out.extend_from_slice(&hs_be[1..4]);
    out.extend_from_slice(&hs_ver.to_be_bytes());
    out.extend_from_slice(CLIENT_RANDOM);
    out.push(0x00);
    out.extend_from_slice(&0x0004u16.to_be_bytes());
    out.extend_from_slice(&cs.to_be_bytes());
    out.extend_from_slice(&0x1302u16.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]);
    out.extend_from_slice(&u16::try_from(exts_len).unwrap_or(u16::MAX).to_be_bytes());

    out.extend_from_slice(&0x0000u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(sni_ext_len).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(3usize.saturating_add(sni_bytes.len()))
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.push(0x00);
    out.extend_from_slice(
        &u16::try_from(sni_bytes.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(sni_bytes);

    out.extend_from_slice(&0x0010u16.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(alpn_ext_len)
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(
        &u16::try_from(1usize.saturating_add(alpn_bytes.len()))
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.push(u8::try_from(alpn_bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(alpn_bytes);

    out.extend_from_slice(TLS_EXT_TAIL);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
