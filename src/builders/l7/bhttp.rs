//! RFC 9292 Binary Representation of HTTP Messages (`bhttp`) wire payload builder.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::BhttpSpec;
use crate::builders::WireContext;

/// Appends a QUIC/BHTTP variable-length integer (RFC 9000 §16).
pub(crate) fn push_varint(out: &mut Vec<u8>, val: u64) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16384 {
        out.extend_from_slice(&(((val as u16) | 0x4000).to_be_bytes()));
    } else if val < (1 << 30) {
        out.extend_from_slice(&(((val as u32) | 0x8000_0000).to_be_bytes()));
    } else {
        out.extend_from_slice(&((val | 0xC000_0000_0000_0000).to_be_bytes()));
    }
}

/// Appends a varint-length-prefixed byte slice.
fn push_lv(out: &mut Vec<u8>, bytes: &[u8]) {
    push_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Builds a `bhttp` message wrapped in HTTP POST `Content-Type: message/bhttp`.
pub fn build_bhttp_payload(
    _ctx: &WireContext<'_>,
    spec: &BhttpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let indet = spec.indeterminate.unwrap_or(false);
    let resp = spec.response.unwrap_or(false);
    let indicator = match (indet, resp) {
        (false, false) => 0x00u8,
        (false, true) => 0x01u8,
        (true, false) => 0x02u8,
        (true, true) => 0x03u8,
    };
    let mut bhttp = Vec::with_capacity(48);
    bhttp.push(indicator);
    if resp {
        push_varint(&mut bhttp, u64::from(spec.status.unwrap_or(200)));
        if indet {
            bhttp.extend_from_slice(&[0x00, 0x00]); // header terminator + content terminator
        } else {
            bhttp.extend_from_slice(&[0x00, 0x00]); // empty headers + empty content
        }
    } else {
        push_lv(&mut bhttp, spec.method.unwrap_or("GET").as_bytes());
        push_lv(&mut bhttp, spec.scheme.unwrap_or("https").as_bytes());
        push_lv(
            &mut bhttp,
            spec.authority.unwrap_or("example.com").as_bytes(),
        );
        push_lv(&mut bhttp, spec.path.unwrap_or("/hello.txt").as_bytes());
        bhttp.extend_from_slice(&[0x00, 0x00, 0x00]); // headers, content, trailers
    }
    let mut head = String::new();
    let _ = write!(
        head,
        "POST /bhttp HTTP/1.1\r\nHost: relay.example\r\nContent-Type: message/bhttp\r\nContent-Length: {}\r\n\r\n",
        bhttp.len()
    );
    let mut out = Vec::with_capacity(head.len() + bhttp.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&bhttp);
    out.extend_from_slice(payload_bytes);
    out
}
