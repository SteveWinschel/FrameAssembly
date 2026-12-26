//! DNS over QUIC (DoQ) (`doq`) Layer 7 wire payload builder.
//!
//! Standard: RFC 9250 (<https://datatracker.ietf.org/doc/html/rfc9250>).

use alloc::vec::Vec;

use crate::ast::DoqSpec;
use crate::builders::WireContext;

/// Default 8-byte QUIC Destination Connection ID.
pub(crate) const DEFAULT_DCID: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

/// Appends a 1-byte length-prefixed UTF-8 string (capped at 255 bytes) to `out`.
fn push_lstr(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(255);
    out.push(u8::try_from(len).unwrap_or(255));
    if let Some(sl) = bytes.get(..len) {
        out.extend_from_slice(sl);
    }
}

/// Builds a `doq` wire payload from `spec` and `payload_bytes`.
pub fn build_doq_payload(
    _ctx: &WireContext<'_>,
    spec: &DoqSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let dcid = spec.dcid.as_deref().unwrap_or(DEFAULT_DCID);
    let dlen = dcid.len().min(20);
    let scid = spec.scid.as_deref().unwrap_or(&[]);
    let slen = scid.len().min(20);
    let has_meta = spec.sni.is_some() || spec.alpn.is_some() || spec.qname.is_some();

    let mut out = Vec::with_capacity(13 + dlen + slen + 32 + payload_bytes.len());
    out.push(0xC0);
    out.extend_from_slice(&spec.quicver.unwrap_or(1).to_be_bytes());
    out.push(u8::try_from(dlen).unwrap_or(20));
    if let Some(d) = dcid.get(..dlen) {
        out.extend_from_slice(d);
    }
    out.push(u8::try_from(slen).unwrap_or(20));
    if let Some(s) = scid.get(..slen) {
        out.extend_from_slice(s);
    }
    out.push(0x00); // Token length = 0.
    out.push(0x04); // Payload length = 4-byte packet number.
    out.extend_from_slice(&spec.pktnum.unwrap_or(0).to_be_bytes());
    if has_meta {
        out.extend_from_slice(b"DOQM");
        push_lstr(&mut out, spec.sni.unwrap_or(""));
        push_lstr(&mut out, spec.alpn.unwrap_or("doq"));
        push_lstr(&mut out, spec.qname.unwrap_or(""));
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
