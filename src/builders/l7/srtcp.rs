//! Secure RTCP (RFC 3711 SRTCP) (`srtcp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 3711 (The Secure Real-time Transport Protocol - SRTCP).

use alloc::vec::Vec;

use crate::ast::SrtcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `srtcp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0xC8, 0x00, 0x06, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 28-byte RTCP Sender Report prefix preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[
    0x80, 0xC8, 0x00, 0x06, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 10-byte HMAC-SHA1 authentication tag preserved in `DEFAULT_BODY`.
const DEFAULT_TAG: &[u8] = &[0u8; 10];

/// Builds a `srtcp` wire payload from `spec` and `payload_bytes`.
pub fn build_srtcp_payload(
    _ctx: &WireContext<'_>,
    spec: &SrtcpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SrtcpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mki = spec.mki.as_deref().unwrap_or(&[]);
    let authtag = spec.authtag.as_deref().unwrap_or(DEFAULT_TAG);
    let e_idx = (u32::from(spec.encrypted.unwrap_or(false)) << 31)
        | (spec.index.unwrap_or(0) & 0x7FFF_FFFF);

    let mut out =
        Vec::with_capacity(data.len() + 4 + mki.len() + authtag.len() + payload_bytes.len());
    out.extend_from_slice(data);
    out.extend_from_slice(&e_idx.to_be_bytes());
    out.extend_from_slice(mki);
    out.extend_from_slice(authtag);
    out.extend_from_slice(payload_bytes);
    out
}
