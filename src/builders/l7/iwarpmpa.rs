//! iWARP MPA (`iwarpmpa`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5044 (Marker PDU Aligned Framing for TCP Specification) and RFC 6581.

use alloc::vec::Vec;

use crate::ast::IwarpmpaSpec;
use crate::builders::WireContext;

/// Default zero-modifier `iwarpmpa` 22-byte wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x4D, 0x50, 0x41, 0x20, 0x49, 0x44, 0x20, 0x52, 0x65, 0x71, 0x20, 0x46, 0x72, 0x61, 0x6D, 0x65,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `iwarpmpa` RFC 5044 / RFC 6581 startup frame payload from `spec` and `payload_bytes`.
pub fn build_iwarpmpa_payload(
    _ctx: &WireContext<'_>,
    spec: &IwarpmpaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let all_default = spec.isreply.is_none()
        && spec.marker.is_none()
        && spec.crc.is_none()
        && spec.rejected.is_none()
        && spec.enhanced.is_none()
        && spec.revision.is_none()
        && spec.ird.is_none()
        && spec.ord.is_none()
        && spec.privdata.is_none();
    if all_default {
        let mut out = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        out.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }

    let key = if spec.isreply.unwrap_or(false) {
        b"MPA ID Rep Frame"
    } else {
        b"MPA ID Req Frame"
    };
    let enhanced = spec.enhanced.unwrap_or(false) || spec.ird.is_some() || spec.ord.is_some();
    let flags = (u8::from(spec.marker.unwrap_or(false)) << 7)
        | (u8::from(spec.crc.unwrap_or(false)) << 6)
        | (u8::from(spec.rejected.unwrap_or(false)) << 5)
        | (u8::from(enhanced) << 4);
    let revision = spec.revision.unwrap_or(1);
    let privdata = spec.privdata.as_deref().unwrap_or(&[]);
    let pd_len = if enhanced {
        4usize.saturating_add(privdata.len())
    } else {
        privdata.len()
    };

    let mut out = Vec::with_capacity(20 + pd_len + payload_bytes.len());
    out.extend_from_slice(key);
    out.push(flags);
    out.push(revision);
    out.extend_from_slice(&u16::try_from(pd_len).unwrap_or(u16::MAX).to_be_bytes());
    if enhanced {
        out.extend_from_slice(&(spec.ird.unwrap_or(0) & 0x3FFF).to_be_bytes());
        out.extend_from_slice(&(spec.ord.unwrap_or(0) & 0x3FFF).to_be_bytes());
    }
    if !privdata.is_empty() {
        out.extend_from_slice(privdata);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
