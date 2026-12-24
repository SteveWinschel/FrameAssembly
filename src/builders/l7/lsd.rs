//! BitTorrent Local Service Discovery (`lsd`) Layer 7 wire payload builder.
//!
//! Standard: BitTorrent BEP 14 (Local Service Discovery).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::LsdSpec;
use crate::builders::WireContext;

/// Default 20-byte BEP 14 SHA-1 infohash.
pub(crate) const DEFAULT_INFOHASH: &[u8] = &[
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0x01, 0x23, 0x45, 0x67,
];

/// Builds an `lsd` wire payload from `spec` and `payload_bytes`.
pub fn build_lsd_payload(
    _ctx: &WireContext<'_>,
    spec: &LsdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let host = spec.hosthdr.unwrap_or("239.192.152.143:6771");
    let port = spec.port.unwrap_or(6881);
    let ih_bytes = spec.infohash.as_deref().unwrap_or(DEFAULT_INFOHASH);
    let ih_hex = crate::reverse::bytes_to_hex_lower(ih_bytes);
    let mut s = String::new();
    let _ = write!(
        s,
        "BT-SEARCH * HTTP/1.1\r\nHost: {host}\r\nPort: {port}\r\nInfohash: {ih_hex}\r\n"
    );
    if let Some(cookie) = spec.cookie
        && !cookie.is_empty()
    {
        let _ = write!(s, "cookie: {cookie}\r\n");
    }
    s.push_str("\r\n");
    let mut out = Vec::with_capacity(s.len() + payload_bytes.len());
    out.extend_from_slice(s.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
