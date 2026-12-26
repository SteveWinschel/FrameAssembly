//! Syslog over TLS (`syslogtls`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5425 (<https://datatracker.ietf.org/doc/html/rfc5425>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SyslogtlsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `syslogtls` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x16, 0x03, 0x01, 0x00, 0x9C, 0x01, 0x00, 0x00, 0x98, 0x03, 0x03, 0x00, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
    0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x00, 0x00, 0x04, 0x13, 0x01,
    0x13, 0x02, 0x01, 0x00, 0x00, 0x6B, 0x00, 0x00, 0x00, 0x15, 0x00, 0x13, 0x00, 0x00, 0x10, 0x6C,
    0x6F, 0x67, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x00,
    0x10, 0x00, 0x09, 0x00, 0x07, 0x06, 0x73, 0x79, 0x73, 0x6C, 0x6F, 0x67, 0x00, 0x2B, 0x00, 0x05,
    0x04, 0x03, 0x04, 0x03, 0x03, 0x00, 0x0D, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04, 0x00,
    0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1D, 0x00,
    0x20, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0x20,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `syslogtls` wire payload from `spec` and `payload_bytes`.
pub fn build_syslogtls_payload(
    _ctx: &WireContext<'_>,
    spec: &SyslogtlsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SyslogtlsSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    if spec.pri.is_some() || spec.msg.is_some() {
        let pri = spec.pri.unwrap_or(134);
        let msg = spec.msg.map(dec).unwrap_or_default();
        let mut line = String::with_capacity(24 + msg.len());
        let _ = write!(line, "<{pri}>1 - - - - - {msg}");
        let mut prefix = String::with_capacity(12);
        let _ = write!(prefix, "{} ", line.len());
        let mut out = Vec::with_capacity(prefix.len() + line.len() + payload_bytes.len());
        out.extend_from_slice(prefix.as_bytes());
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let sni = spec
        .sni
        .map(dec)
        .unwrap_or_else(|| String::from("log.example.test"));
    let alpn = spec.alpn.map(dec).unwrap_or_else(|| String::from("syslog"));
    let rec_ver = spec.recordversion.unwrap_or(0x0301);
    let hs_ver = spec.handshakeversion.unwrap_or(0x0303);
    let cipher = spec.ciphersuite.unwrap_or(0x1301);

    let tail_exts = &DEFAULT_BODY[92..];
    let mut exts = Vec::with_capacity(32 + sni.len() + alpn.len() + tail_exts.len());
    // SNI extension (0x0000)
    let sni_b = sni.as_bytes();
    let sni_name_len = u16::try_from(sni_b.len()).unwrap_or(u16::MAX);
    let sni_list_len = sni_name_len.saturating_add(3);
    let sni_ext_len = sni_list_len.saturating_add(2);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&sni_name_len.to_be_bytes());
    exts.extend_from_slice(sni_b);
    // ALPN extension (0x0010)
    let alpn_b = alpn.as_bytes();
    let alpn_item_len = u8::try_from(alpn_b.len()).unwrap_or(u8::MAX);
    let alpn_list_len = u16::from(alpn_item_len).saturating_add(1);
    let alpn_ext_len = alpn_list_len.saturating_add(2);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&alpn_ext_len.to_be_bytes());
    exts.extend_from_slice(&alpn_list_len.to_be_bytes());
    exts.push(alpn_item_len);
    exts.extend_from_slice(&alpn_b[..usize::from(alpn_item_len)]);
    // Remaining extensions
    exts.extend_from_slice(tail_exts);

    let mut ch = Vec::with_capacity(44 + exts.len());
    ch.extend_from_slice(&hs_ver.to_be_bytes());
    ch.extend_from_slice(&DEFAULT_BODY[11..43]); // deterministic client random
    ch.push(0x00); // session id len
    ch.extend_from_slice(&0x0004u16.to_be_bytes());
    ch.extend_from_slice(&cipher.to_be_bytes());
    ch.extend_from_slice(&0x1302u16.to_be_bytes());
    ch.extend_from_slice(&[0x01, 0x00]); // compression methods
    ch.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(u16::MAX).to_be_bytes());
    ch.extend_from_slice(&exts);

    let hs_len = ch.len();
    let rec_len = u16::try_from(4usize.saturating_add(hs_len)).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(9 + hs_len + payload_bytes.len());
    out.push(0x16);
    out.extend_from_slice(&rec_ver.to_be_bytes());
    out.extend_from_slice(&rec_len.to_be_bytes());
    out.push(0x01);
    out.extend_from_slice(&(hs_len as u32).to_be_bytes()[1..4]);
    out.extend_from_slice(&ch);
    out.extend_from_slice(payload_bytes);
    out
}
