//! Datagram Transport Layer Security (`dtls`, RFC 6347 / RFC 9147) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire DTLS 1.2 (`0xFEFD`) records and handshake
//! fragments carried by default over UDP port `4433`. Each packet begins with a 13-byte DTLS
//! record header (`content_type`, `0xFEFD` version, 16-bit `epoch`, 48-bit `seqnum`, and 16-bit
//! fragment length), wrapping either 12-byte unfragmented DTLS handshake messages (`clienthello`,
//! `helloverifyrequest`, `serverhello`, `certificate`, `finished`) or Alert / Application Data
//! record bodies (`alert`, `appdata`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b dtls [clienthello|helloverifyrequest|serverhello|certificate|finished|appdata|alert] [epoch <u16>] [seqnum <u64>] [cookie <hex>] [sni <str>] [ciphersuite <u16>] [alpn <str>]`

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Encodes a 24-bit big-endian unsigned integer.
fn push_u24(out: &mut Vec<u8>, val: usize) {
    let b = (val as u32).to_be_bytes();
    out.extend_from_slice(&b[1..4]);
}

/// Appends a 2-byte extension type and length-prefixed body onto `exts`.
fn push_ext(exts: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    let len = body.len().min(usize::from(u16::MAX)) as u16;
    exts.extend_from_slice(&ext_type.to_be_bytes());
    exts.extend_from_slice(&len.to_be_bytes());
    exts.extend_from_slice(&body[..usize::from(len)]);
}

/// Decodes C-style string escapes into UTF-8 bytes when building SNI / ALPN extensions.
fn decode_str_field(s: &str) -> String {
    crate::parser::unescape_string(s).unwrap_or_else(|_| String::from(s))
}

/// Builds common SNI (`0x0000`), ALPN (`0x0010`), and custom payload (`0xFFFF`) extensions.
fn build_dtls_extensions(spec: &DtlsSpec, allow_sni: bool, payload_bytes: &[u8]) -> Vec<u8> {
    let mut exts = Vec::new();
    if allow_sni && let Some(raw_sni) = spec.sni {
        let sni_str = decode_str_field(raw_sni);
        let raw = sni_str.as_bytes();
        let name = &raw[..raw.len().min(usize::from(u16::MAX) - 5)];
        let list_len = (3 + name.len()) as u16;
        let mut sni_body = Vec::with_capacity(5 + name.len());
        sni_body.extend_from_slice(&list_len.to_be_bytes());
        sni_body.push(0x00); // host_name
        sni_body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_body.extend_from_slice(name);
        push_ext(&mut exts, 0x0000, &sni_body);
    }
    if let Some(raw_alpn) = spec.alpn {
        let alpn_str = decode_str_field(raw_alpn);
        let proto = alpn_str.as_bytes();
        let plen = proto.len().min(usize::from(u8::MAX));
        let mut alpn_body = Vec::with_capacity(3 + plen);
        alpn_body.extend_from_slice(&((1 + plen) as u16).to_be_bytes());
        alpn_body.push(plen as u8);
        alpn_body.extend_from_slice(&proto[..plen]);
        push_ext(&mut exts, 0x0010, &alpn_body);
    }
    if !payload_bytes.is_empty() {
        push_ext(&mut exts, 0xFFFF, payload_bytes);
    }
    exts
}

/// Wraps a DTLS handshake body in a 12-byte unfragmented DTLS handshake header (`msg_seq = 0`).
fn wrap_handshake(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + body.len());
    out.push(hs_type);
    push_u24(&mut out, body.len());
    out.extend_from_slice(&0u16.to_be_bytes()); // message_seq = 0
    out.extend_from_slice(&[0u8; 3]); // fragment_offset = 0
    push_u24(&mut out, body.len()); // fragment_length == length
    out.extend_from_slice(body);
    out
}

/// Builds an RFC 6347 / RFC 9147 DTLS record and optional handshake message.
///
/// Syntax mapping: `dtls [clienthello|helloverifyrequest|serverhello|certificate|finished|appdata|alert] [epoch <u16>] [seqnum <u64>] [cookie <hex>] [sni <str>] [ciphersuite <u16>] [alpn <str>]`
#[doc(alias = "DTLS")]
#[doc(alias = "RFC6347")]
#[doc(alias = "4433")]
pub fn build_dtls_payload(_ctx: &WireContext, spec: &DtlsSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let mode = spec.msg_type.unwrap_or("clienthello");
    let epoch = spec
        .epoch
        .unwrap_or(if matches!(mode, "finished" | "appdata") {
            1
        } else {
            0
        });
    let seq_num = spec.seq_num.unwrap_or(0) & 0xFFFF_FFFF_FFFF;
    let cs = spec.ciphersuite.unwrap_or(0xc02f);

    let (content_type, fragment) = match mode {
        "alert" => {
            let body = if payload_bytes.is_empty() {
                vec![0x02, 0x28]
            } else {
                payload_bytes.to_vec()
            };
            (21u8, body)
        }
        "appdata" => {
            let body = if payload_bytes.is_empty() {
                vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]
            } else {
                payload_bytes.to_vec()
            };
            (23u8, body)
        }
        "certificate" => {
            let body = if payload_bytes.is_empty() {
                vec![0x00, 0x00, 0x00]
            } else {
                payload_bytes.to_vec()
            };
            (22u8, wrap_handshake(11, &body))
        }
        "finished" => {
            let body = if payload_bytes.is_empty() {
                vec![0x33; 12]
            } else {
                payload_bytes.to_vec()
            };
            (22u8, wrap_handshake(20, &body))
        }
        "helloverifyrequest" => {
            let cookie = spec.cookie.as_deref().unwrap_or(&[0xde, 0xad, 0xbe, 0xef]);
            let clen = cookie.len().min(usize::from(u8::MAX));
            let mut body = Vec::with_capacity(3 + clen);
            body.extend_from_slice(&0xFEFDu16.to_be_bytes());
            body.push(clen as u8);
            body.extend_from_slice(&cookie[..clen]);
            (22u8, wrap_handshake(3, &body))
        }
        "serverhello" => {
            let exts = build_dtls_extensions(spec, false, payload_bytes);
            let mut body = Vec::with_capacity(42 + exts.len());
            body.extend_from_slice(&0xFEFDu16.to_be_bytes());
            body.extend_from_slice(&[0x22u8; 32]);
            body.push(0x00); // session_id len
            body.extend_from_slice(&cs.to_be_bytes());
            body.push(0x00); // compression null
            if !exts.is_empty() {
                let elen = exts.len().min(usize::from(u16::MAX)) as u16;
                body.extend_from_slice(&elen.to_be_bytes());
                body.extend_from_slice(&exts[..usize::from(elen)]);
            }
            (22u8, wrap_handshake(2, &body))
        }
        _ => {
            let cookie = spec.cookie.as_deref().unwrap_or(&[]);
            let clen = cookie.len().min(usize::from(u8::MAX));
            let exts = build_dtls_extensions(spec, true, payload_bytes);
            let mut body = Vec::with_capacity(46 + clen + exts.len());
            body.extend_from_slice(&0xFEFDu16.to_be_bytes());
            body.extend_from_slice(&[0x11u8; 32]);
            body.push(0x00); // session_id len
            body.push(clen as u8);
            body.extend_from_slice(&cookie[..clen]);
            body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
            body.extend_from_slice(&cs.to_be_bytes());
            body.extend_from_slice(&[0x01, 0x00]); // compression_methods: 1x null
            if !exts.is_empty() {
                let elen = exts.len().min(usize::from(u16::MAX)) as u16;
                body.extend_from_slice(&elen.to_be_bytes());
                body.extend_from_slice(&exts[..usize::from(elen)]);
            }
            (22u8, wrap_handshake(1, &body))
        }
    };

    let frag_len = fragment.len().min(usize::from(u16::MAX)) as u16;
    let seq_be = seq_num.to_be_bytes();
    let mut out = Vec::with_capacity(13 + usize::from(frag_len));
    out.push(content_type);
    out.extend_from_slice(&0xFEFDu16.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq_be[2..8]);
    out.extend_from_slice(&frag_len.to_be_bytes());
    out.extend_from_slice(&fragment[..usize::from(frag_len)]);
    out
}
