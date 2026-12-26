//! BSD New Talk (ntalk) Control Protocol (`ntalk`) Layer 7 wire payload builder.
//!
//! Standard: BSD 4.3 ntalkd(8) (<https://man.openbsd.org/talkd.8>).

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::NtalkSpec;
use crate::builders::WireContext;

/// Default sockaddr IPv4 address.
pub(crate) const DEFAULT_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// Appends a 16-byte BSD `osockaddr` carrying `AF_INET`, port `12345`, and `ip`.
fn push_osockaddr(out: &mut Vec<u8>, ip: Ipv4Addr) {
    out.extend_from_slice(&[0x00, 0x02, 0x30, 0x39]);
    out.extend_from_slice(&ip.octets());
    out.extend_from_slice(&[0u8; 8]);
}

/// Appends a NUL-padded fixed-width ASCII field of `width` bytes.
fn push_cstr_padded(out: &mut Vec<u8>, text: &str, width: usize) {
    let bytes = text.as_bytes();
    let n = bytes.len().min(width);
    out.extend_from_slice(&bytes[..n]);
    for _ in n..width {
        out.push(0x00);
    }
}

/// Builds a `ntalk` wire payload from `spec` and `payload_bytes`.
pub fn build_ntalk_payload(
    _ctx: &WireContext<'_>,
    spec: &NtalkSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(84 + payload_bytes.len());
    body.push(spec.talkver.unwrap_or(1));
    body.push(spec.msgtype.unwrap_or(1));
    body.push(spec.answer.unwrap_or(0));
    body.push(0x00);
    body.extend_from_slice(&spec.idnum.unwrap_or(0).to_be_bytes());
    push_osockaddr(&mut body, spec.ansaddr.unwrap_or(DEFAULT_ADDR));
    push_osockaddr(&mut body, spec.ctladdr.unwrap_or(DEFAULT_ADDR));
    body.extend_from_slice(&spec.pid.unwrap_or(1000).to_be_bytes());
    push_cstr_padded(&mut body, spec.luser.unwrap_or("alice"), 12);
    push_cstr_padded(&mut body, spec.ruser.unwrap_or("bob"), 12);
    push_cstr_padded(&mut body, spec.rtty.unwrap_or("pts/0"), 16);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
