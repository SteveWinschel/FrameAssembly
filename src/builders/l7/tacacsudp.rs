//! Classic TACACS (RFC 1492, UDP 49) (`tacacsudp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 1492 (An Access Control Protocol, Sometimes Called TACACS).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::TacacsudpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tacacsudp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `tacacsudp` wire payload from `spec` and `payload_bytes`.
pub fn build_tacacsudp_payload(
    _ctx: &WireContext<'_>,
    spec: &TacacsudpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TacacsudpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let uname = spec.username.map(dec).unwrap_or_default();
    let ub = uname.as_bytes();
    let userlen = spec
        .userlen
        .unwrap_or_else(|| u8::try_from(ub.len()).unwrap_or(u8::MAX));
    let dest = spec.destaddr.unwrap_or(Ipv4Addr::new(10, 0, 0, 1));

    let mut out = Vec::with_capacity(16 + ub.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(0));
    out.push(spec.r#type.unwrap_or(1));
    out.extend_from_slice(&spec.nonce.unwrap_or(1).to_be_bytes());
    out.push(userlen);
    out.push(spec.passlen.unwrap_or(0));
    out.extend_from_slice(&dest.octets());
    out.push(spec.response.unwrap_or(1));
    out.push(spec.reason.unwrap_or(1));
    out.extend_from_slice(&spec.destport.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00]);
    out.extend_from_slice(ub);
    out.extend_from_slice(payload_bytes);
    out
}
