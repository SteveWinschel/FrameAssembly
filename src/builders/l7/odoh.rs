//! Oblivious DNS over HTTPS (ODoH) (`odoh`) Layer 7 wire payload builder.
//!
//! Standard: RFC 9230 (<https://datatracker.ietf.org/doc/html/rfc9230>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OdohSpec;
use crate::builders::WireContext;

/// Default 4-byte ODoH KeyConfig identifier placeholder.
pub(crate) const DEFAULT_KEYID: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
/// Default 4-byte HPKE-encrypted DNS message placeholder.
pub(crate) const DEFAULT_ENCRYPTED: [u8; 4] = [0xAA, 0xBB, 0xCC, 0xDD];

/// Builds a `odoh` wire payload from `spec` and `payload_bytes`.
pub fn build_odoh_payload(
    _ctx: &WireContext<'_>,
    spec: &OdohSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let default_mt = if spec.status.is_some() { 2 } else { 1 };
    let msgtype = spec.msgtype.unwrap_or(default_mt);
    let keyid = spec.keyid.as_deref().unwrap_or(&DEFAULT_KEYID);
    let encrypted = spec.encrypted.as_deref().unwrap_or(&DEFAULT_ENCRYPTED);
    let mut msg = Vec::with_capacity(5 + keyid.len() + encrypted.len());
    msg.push(msgtype);
    msg.extend_from_slice(&(keyid.len().min(u16::MAX as usize) as u16).to_be_bytes());
    msg.extend_from_slice(keyid);
    msg.extend_from_slice(&(encrypted.len().min(u16::MAX as usize) as u16).to_be_bytes());
    msg.extend_from_slice(encrypted);

    let mut head = String::new();
    if let Some(status) = spec.status {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            502 => "Bad Gateway",
            _ => "OK",
        };
        let _ = write!(
            head,
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/oblivious-dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            msg.len()
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let uri = spec.uri.unwrap_or("/dns-query");
        let hosthdr = spec.hosthdr.unwrap_or("odoh.example.test");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nContent-Type: application/oblivious-dns-message\r\nAccept: application/oblivious-dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            msg.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + msg.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&msg);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
