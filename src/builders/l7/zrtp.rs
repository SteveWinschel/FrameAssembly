//! ZRTP Media Path Key Negotiation (RFC 6189) (`zrtp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 6189 (ZRTP: Media Path Key Agreement for Unicast SRTP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::ZrtpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zrtp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x00, 0x00, 0x01, 0x5A, 0x52, 0x54, 0x50, 0x00, 0x00, 0x00, 0x00, 0x50, 0x5A, 0x00, 0x03,
    0x50, 0x69, 0x6E, 0x67, 0x20, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x52, 0x13, 0x83, 0xA2,
];

/// Default 8-byte zero ZRTP message payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `zrtp` wire payload from `spec` and `payload_bytes`.
pub fn build_zrtp_payload(
    _ctx: &WireContext<'_>,
    spec: &ZrtpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ZrtpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let cookie = spec.cookie.map(dec).unwrap_or_else(|| String::from("ZRTP"));
    let mut c4 = [0u8; 4];
    let cb = cookie.as_bytes();
    let cn = cb.len().min(4);
    c4[..cn].copy_from_slice(&cb[..cn]);

    let mtype = spec
        .msgtype
        .map(dec)
        .unwrap_or_else(|| String::from("Ping"));
    let mut m8 = [b' '; 8];
    let mb = mtype.as_bytes();
    let mn = mb.len().min(8);
    m8[..mn].copy_from_slice(&mb[..mn]);

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let words = u16::try_from((12usize.saturating_add(data.len())).div_ceil(4)).unwrap_or(u16::MAX);
    let b0 = ((spec.version.unwrap_or(0) & 0x03) << 6) | 0x10;

    let mut out = Vec::with_capacity(28 + data.len() + payload_bytes.len());
    out.push(b0);
    out.push(0x00);
    out.extend_from_slice(&spec.sequence.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&c4);
    out.extend_from_slice(&spec.sourceid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0x50, 0x5A]);
    out.extend_from_slice(&words.to_be_bytes());
    out.extend_from_slice(&m8);
    out.extend_from_slice(data);
    let crc = crate::builders::carriers::crc32c(&out);
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
